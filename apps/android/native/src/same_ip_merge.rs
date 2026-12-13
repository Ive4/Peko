//! Mobile Same-IP protocol priority editor draft and active-subscription merge preview state.

use anyhow::Result;
use clash_mobile_runtime::Session;
use clash_mobile_runtime::core::{
    self,
    config::{
        Language, Settings,
        same_ip_merge::{self, SameIpMergePreview},
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PriorityRow {
    pub key: String,
    pub label: String,
    pub rank: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreviewRow {
    pub address: String,
    pub kept: String,
    pub removed: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SameIpMergeProjection {
    pub summary: String,
    pub priority_recommended: bool,
    pub priority_dirty: bool,
    pub preview_busy: bool,
    pub preview_status: String,
    pub preview_error: String,
    pub priority_rows: Vec<PriorityRow>,
    pub preview_rows: Vec<PreviewRow>,
}

pub(crate) struct MobileSameIpMergeState {
    open: bool,
    draft: Vec<String>,
    saved_priority: Vec<String>,
    saved_match_domains: bool,
    saved_active_profile: Option<String>,
    preview: Option<SameIpMergePreview>,
    preview_error: String,
}

impl MobileSameIpMergeState {
    pub(crate) fn new(settings: &Settings) -> Self {
        Self {
            open: false,
            draft: settings.merge_same_ip_protocol_priority.clone(),
            saved_priority: settings.merge_same_ip_protocol_priority.clone(),
            saved_match_domains: settings.merge_same_ip_match_domains,
            saved_active_profile: settings.active_profile.clone(),
            preview: None,
            preview_error: String::new(),
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        self.open
    }

    pub(crate) fn open(&mut self, session: &Session, language: Language) {
        self.open = true;
        self.record_saved(&session.settings);
        self.draft = session.settings.merge_same_ip_protocol_priority.clone();
        self.refresh_preview(session, language);
    }

    pub(crate) fn close(&mut self, settings: &Settings) {
        self.open = false;
        self.preview = None;
        self.preview_error.clear();
        self.record_saved(settings);
        self.draft = settings.merge_same_ip_protocol_priority.clone();
    }

    pub(crate) fn move_item(
        &mut self,
        session: &Session,
        key: &str,
        direction: &str,
        language: Language,
    ) -> bool {
        let Some(index) = self.draft.iter().position(|item| item == key) else {
            return false;
        };
        let changed = match direction {
            "top" if index > 0 => {
                let item = self.draft.remove(index);
                self.draft.insert(0, item);
                true
            }
            "up" if index > 0 => {
                self.draft.swap(index, index - 1);
                true
            }
            "down" if index + 1 < self.draft.len() => {
                self.draft.swap(index, index + 1);
                true
            }
            _ => false,
        };
        if changed && self.open {
            self.refresh_preview(session, language);
        }
        changed
    }

    pub(crate) fn reset_draft(&mut self, session: &Session, language: Language) -> bool {
        let recommended = same_ip_merge::recommended_protocol_priority();
        if self.draft == recommended {
            return false;
        }
        self.draft = recommended;
        if self.open {
            self.refresh_preview(session, language);
        }
        true
    }

    pub(crate) fn refresh_preview(&mut self, session: &Session, language: Language) {
        match session
            .preview_same_ip_merge(session.settings.merge_same_ip_match_domains, &self.draft)
        {
            Ok(preview) => {
                self.preview = Some(preview);
                self.preview_error.clear();
            }
            Err(error) => {
                let raw = format!("{error:#}");
                self.preview_error = core::error_message::localize(&raw, language).into_owned();
            }
        }
    }

    pub(crate) fn apply(&mut self, session: &mut Session, language: Language) -> Result<()> {
        let mut next = session.settings.clone();
        next.merge_same_ip_protocol_priority = self.draft.clone();
        session.commit_settings(next)?;
        self.record_saved(&session.settings);
        self.draft = session.settings.merge_same_ip_protocol_priority.clone();
        if self.open {
            self.refresh_preview(session, language);
        }
        Ok(())
    }

    pub(crate) fn sync_after_session_change(
        &mut self,
        session: &Session,
        force_preview: bool,
        language: Language,
    ) {
        let priority_changed =
            session.settings.merge_same_ip_protocol_priority != self.saved_priority;
        let domains_changed =
            session.settings.merge_same_ip_match_domains != self.saved_match_domains;
        let profile_changed = session.settings.active_profile != self.saved_active_profile;
        let draft_was_clean = self.draft == self.saved_priority;
        if priority_changed || draft_was_clean {
            self.draft = session.settings.merge_same_ip_protocol_priority.clone();
        }
        self.record_saved(&session.settings);
        if self.open && (force_preview || priority_changed || domains_changed || profile_changed) {
            self.refresh_preview(session, language);
        }
    }

    pub(crate) fn project(
        &self,
        settings: &Settings,
        visible: bool,
        language: Language,
    ) -> SameIpMergeProjection {
        let top = settings
            .merge_same_ip_protocol_priority
            .iter()
            .take(4)
            .map(|entry| same_ip_merge::protocol_display_label(entry).into_owned())
            .collect::<Vec<_>>()
            .join(" > ");
        let summary = if same_ip_merge::is_recommended_protocol_priority(
            &settings.merge_same_ip_protocol_priority,
        ) {
            crate::messages::same_ip_summary_recommended(language, &top)
        } else {
            crate::messages::same_ip_summary_custom(language, &top)
        };
        let preview_visible = visible && self.open;
        let preview_status = if !self.open {
            String::new()
        } else if settings.active_profile.is_none() {
            crate::messages::same_ip_preview_no_profile(language).to_owned()
        } else if let Some(preview) = &self.preview {
            if preview.builtin {
                crate::messages::same_ip_preview_builtin(language).to_owned()
            } else if preview.merged_group_count == 0 {
                crate::messages::same_ip_preview_none(language, preview.total_nodes)
            } else {
                crate::messages::same_ip_preview_summary(
                    language,
                    preview.resulting_nodes,
                    preview.total_nodes,
                    preview.merged_group_count,
                )
            }
        } else {
            String::new()
        };
        let priority_rows = if preview_visible {
            self.draft
                .iter()
                .enumerate()
                .map(|(index, key)| PriorityRow {
                    key: key.clone(),
                    label: same_ip_merge::protocol_display_label(key).into_owned(),
                    rank: (index + 1) as i32,
                })
                .collect()
        } else {
            Vec::new()
        };
        let preview_rows = if preview_visible {
            self.preview
                .as_ref()
                .map(|preview| {
                    preview
                        .groups
                        .iter()
                        .map(|group| {
                            let removed_joined = group
                                .removed
                                .iter()
                                .map(|node| format!("{} ({})", node.name, node.detail))
                                .collect::<Vec<_>>()
                                .join(" · ");
                            PreviewRow {
                                address: group.address.clone(),
                                kept: crate::messages::same_ip_preview_kept(
                                    language,
                                    &group.kept.detail,
                                    &group.kept.name,
                                ),
                                removed: crate::messages::same_ip_preview_removed(
                                    language,
                                    &removed_joined,
                                ),
                            }
                        })
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        SameIpMergeProjection {
            summary,
            priority_recommended: same_ip_merge::is_recommended_protocol_priority(&self.draft),
            priority_dirty: self.draft != settings.merge_same_ip_protocol_priority,
            preview_busy: false,
            preview_status,
            preview_error: if self.open {
                self.preview_error.clone()
            } else {
                String::new()
            },
            priority_rows,
            preview_rows,
        }
    }

    fn record_saved(&mut self, settings: &Settings) {
        self.saved_priority = settings.merge_same_ip_protocol_priority.clone();
        self.saved_match_domains = settings.merge_same_ip_match_domains;
        self.saved_active_profile = settings.active_profile.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clash_mobile_runtime::NativeHost;
    use serde_json::{Value, json};
    use std::sync::Arc;

    #[derive(Default)]
    struct FakeHost;

    impl NativeHost for FakeHost {
        fn request(&self, _command: Value) -> Result<Value> {
            Ok(json!({"ok": true}))
        }
    }

    #[tokio::test]
    async fn mobile_same_ip_merge_state_reorders_previews_applies_and_releases_when_hidden() {
        const SUBSCRIPTION: &str = "\
proxies:
  - { name: Node-VLESS, type: vless, server: 203.0.113.10, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true }
  - { name: Node-Trojan, type: trojan, server: 203.0.113.10, port: 443, password: secret }
proxy-groups:
  - { name: Auto, type: select, proxies: [Node-VLESS, Node-Trojan] }
rules:
  - MATCH,Auto
";
        let root = tempfile::tempdir().unwrap();
        let mut session = Session::open(root.path().into(), Arc::new(FakeHost)).unwrap();
        session
            .save_profile(None, "SameIpMobile", "", Some(SUBSCRIPTION))
            .await
            .unwrap();
        let id = session.profiles.last().unwrap().id.clone();
        session.activate(&id).unwrap();
        session.initialize().unwrap();

        let mut next = session.settings.clone();
        next.merge_same_ip_protocols = true;
        session.commit_settings(next).unwrap();

        let mut state = MobileSameIpMergeState::new(&session.settings);
        let closed = state.project(&session.settings, true, Language::SimplifiedChinese);
        assert!(closed.priority_rows.is_empty());
        assert!(closed.preview_rows.is_empty());
        assert!(closed.summary.starts_with("推荐顺序："));

        state.open(&session, Language::SimplifiedChinese);
        let opened = state.project(&session.settings, true, Language::SimplifiedChinese);
        assert!(!opened.priority_dirty);
        assert!(opened.priority_recommended);
        assert_eq!(
            opened.priority_rows.len(),
            same_ip_merge::RECOMMENDED_PROTOCOL_PRIORITY.len()
        );
        assert_eq!(opened.priority_rows[0].key, "vless");
        assert_eq!(opened.preview_rows.len(), 1);
        assert!(opened.preview_rows[0].kept.contains("Node-VLESS"));
        assert!(opened.preview_rows[0].removed.contains("Node-Trojan"));
        assert!(opened.preview_status.contains("2 → 1"));

        // Move trojan to top -> draft changes immediately and updates live preview.
        assert!(state.move_item(&session, "trojan", "top", Language::SimplifiedChinese));
        let moved = state.project(&session.settings, true, Language::SimplifiedChinese);
        assert!(moved.priority_dirty);
        assert!(!moved.priority_recommended);
        assert_eq!(moved.priority_rows[0].key, "trojan");
        assert!(moved.preview_rows[0].kept.contains("Node-Trojan"));
        assert!(moved.preview_rows[0].removed.contains("Node-VLESS"));

        // Hiding drops Slint projection lists without dropping draft.
        let hidden = state.project(&session.settings, false, Language::SimplifiedChinese);
        assert!(hidden.priority_rows.is_empty());
        assert!(hidden.preview_rows.is_empty());
        assert!(hidden.priority_dirty);

        // Applying persists new priority order and reloads runtime YAML.
        state
            .apply(&mut session, Language::SimplifiedChinese)
            .unwrap();
        let applied = state.project(&session.settings, true, Language::English);
        assert!(!applied.priority_dirty);
        assert!(!applied.priority_recommended);
        assert!(applied.summary.starts_with("Custom: Trojan"));
        assert!(
            applied.preview_rows[0]
                .kept
                .starts_with("Keep: Node-Trojan")
        );
        let runtime_yaml =
            core::config::read_runtime_config(&session.store.runtime().join("config.yaml"))
                .unwrap();
        assert!(runtime_yaml.contains("Node-Trojan"));
        assert!(!runtime_yaml.contains("Node-VLESS"));

        // Reset puts recommended back in draft until applied, and close resets unsaved draft.
        assert!(state.reset_draft(&session, Language::English));
        let reset = state.project(&session.settings, true, Language::English);
        assert!(reset.priority_recommended);
        assert!(reset.priority_dirty);

        state.close(&session.settings);
        let after_close = state.project(&session.settings, true, Language::English);
        assert!(after_close.priority_rows.is_empty());
        assert!(after_close.preview_rows.is_empty());
        assert!(!after_close.priority_dirty);
    }
}
