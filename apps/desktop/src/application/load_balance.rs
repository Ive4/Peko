//! Desktop state and async controller bridge for cross-subscription load-balance editing and health diagnostics.
use super::*;
use peko_client_core::api::GroupHealthSnapshot;
use peko_client_core::config::load_balance_groups::{
    CrossSubLoadBalanceGroup, GroupPreview, LbHealthPolicyConfig, LbStrategy,
};
use peko_client_core::config::{parse_profile, read_profile};
use peko_client_runtime::control::{Command, desktop_load_balance_request};
use uuid::Uuid;

#[derive(Debug)]
pub(super) struct LbEditor {
    pub session: Uuid,
    pub revision: u64,
    pub profile_id: String,
    pub profile_name: String,
    pub groups: Vec<CrossSubLoadBalanceGroup>,
    pub selected_id: Option<Uuid>,
    pub attach_candidates: Vec<String>,
    pub interval_text: String,
    pub timeout_text: String,
    pub confirm_delay_text: String,
    pub busy: bool,
    pub saving: bool,
    pub preview: Option<GroupPreview>,
    pub preview_revision: u64,
    pub error: String,
}

impl LbEditor {
    pub(super) fn selected_group(&self) -> Option<&CrossSubLoadBalanceGroup> {
        let id = self.selected_id?;
        self.groups.iter().find(|group| group.id == id)
    }

    pub(super) fn selected_group_mut(&mut self) -> Option<&mut CrossSubLoadBalanceGroup> {
        let id = self.selected_id?;
        self.groups.iter_mut().find(|group| group.id == id)
    }

    pub(super) fn sync_numeric_buffers(&mut self) {
        if let Some(group) = self.selected_group().cloned() {
            self.interval_text = group.health_policy.interval_seconds.to_string();
            self.timeout_text = group.health_policy.timeout_ms.to_string();
            self.confirm_delay_text = group.health_policy.confirm_delay_ms.to_string();
        } else {
            self.interval_text.clear();
            self.timeout_text.clear();
            self.confirm_delay_text.clear();
        }
    }

    fn apply_numeric_buffers(&mut self) -> Result<(), String> {
        let Some(selected_id) = self.selected_id else {
            return Ok(());
        };
        let interval: u64 = self
            .interval_text
            .trim()
            .parse()
            .map_err(|_| "健康检查间隔必须是正整数（秒）".to_owned())?;
        let timeout: u64 = self
            .timeout_text
            .trim()
            .parse()
            .map_err(|_| "健康检查超时必须是整数（毫秒）".to_owned())?;
        let confirm_delay: u64 = self
            .confirm_delay_text
            .trim()
            .parse()
            .map_err(|_| "确认探测退避必须是整数（毫秒）".to_owned())?;
        if let Some(group) = self.groups.iter_mut().find(|g| g.id == selected_id) {
            group.health_policy.interval_seconds = interval;
            group.health_policy.timeout_ms = timeout;
            group.health_policy.confirm_delay_ms = confirm_delay;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub(super) enum GroupHealthSnapshotKind {
    LoadBalance(GroupHealthSnapshot),
    Auto(peko_client_core::api::Proxy),
}

#[derive(Debug)]
pub(super) struct GroupHealthViewer {
    pub session: Uuid,
    pub group: String,
    pub is_auto: bool,
    pub busy: bool,
    pub snapshot: Option<GroupHealthSnapshotKind>,
    pub error: String,
}

#[derive(Debug, Clone)]
pub(crate) enum LbReply {
    Previewed(Uuid, u64, Result<GroupPreview, String>),
    Saved(Uuid, Result<(), String>),
    HealthLoaded(Uuid, Result<Option<GroupHealthSnapshot>, String>),
    HealthRetested(Uuid, Result<GroupHealthSnapshot, String>),
    AutoHealthLoaded(Uuid, Result<peko_client_core::api::Proxy, String>),
}

fn select_group_names(raw_yaml: &str) -> Vec<String> {
    let Ok(map) = parse_profile(raw_yaml) else {
        return Vec::new();
    };
    let Some(groups) = map
        .get("proxy-groups")
        .and_then(yaml_serde::Value::as_sequence)
    else {
        return Vec::new();
    };
    groups
        .iter()
        .filter_map(|item| {
            let kind = item.get("type").and_then(yaml_serde::Value::as_str)?;
            if kind == "select" {
                item.get("name")
                    .and_then(yaml_serde::Value::as_str)
                    .map(str::to_owned)
            } else {
                None
            }
        })
        .collect()
}

fn format_err(error: anyhow::Error) -> String {
    format!("{error:#}")
}

impl App {
    pub(super) fn open_lb_editor(
        &mut self,
        profile_id: &str,
        focus_group_name: Option<&str>,
    ) -> Task<Message> {
        if self.working
            || self.exiting
            || self.settings.claude_protection.is_some()
            || self.claude.protection_pending.is_some()
        {
            return Task::none();
        }
        let target_id = if profile_id.is_empty() {
            match self.settings.active_profile.as_deref() {
                Some(id) => id.to_owned(),
                None => return Task::none(),
            }
        } else {
            profile_id.to_owned()
        };
        let Some(profile) = self
            .profiles
            .iter()
            .find(|p| p.id == target_id && !p.is_default())
        else {
            self.show_notice(
                self.presentation_language
                    .text(
                        "默认直连配置不支持新增跨订阅负载均衡组，请先选择或导入普通订阅",
                        "Select or import a subscription profile before adding cross-subscription load-balance groups.",
                    )
                    .into(),
                true,
            );
            return Task::none();
        };

        let attach_candidates = peko_client_core::config::Store::discover()
            .ok()
            .and_then(|store| store.profile_path(&target_id).ok())
            .and_then(|path| read_profile(&path).ok())
            .map(|raw| select_group_names(&raw))
            .unwrap_or_default();

        let groups = self
            .settings
            .load_balance_groups
            .get(&target_id)
            .cloned()
            .unwrap_or_default();
        let selected_id = focus_group_name
            .and_then(|name| groups.iter().find(|g| g.name == name))
            .or_else(|| groups.first())
            .map(|g| g.id);

        let mut editor = LbEditor {
            session: Uuid::new_v4(),
            revision: 1,
            profile_id: target_id,
            profile_name: profile.display_name(self.presentation_language).to_owned(),
            groups,
            selected_id,
            attach_candidates,
            interval_text: String::new(),
            timeout_text: String::new(),
            confirm_delay_text: String::new(),
            busy: false,
            saving: false,
            preview: None,
            preview_revision: 0,
            error: String::new(),
        };
        editor.sync_numeric_buffers();
        self.confirmation = None;
        self.profile_editor = None;
        self.profile_extension = None;
        self.group_health = None;
        self.import_open = false;
        self.accent_open = false;
        self.lb_editor = Some(editor);
        self.request_lb_preview()
    }

    pub(super) fn request_lb_preview(&mut self) -> Task<Message> {
        let Some(editor) = self.lb_editor.as_mut() else {
            return Task::none();
        };
        let Some(group) = editor.selected_group().cloned() else {
            editor.preview = None;
            return Task::none();
        };
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let session = editor.session;
        let revision = editor.revision;
        let profile_id = editor.profile_id.clone();
        editor.busy = true;
        Task::perform(
            async move {
                let result = desktop_load_balance_request(
                    &engine,
                    Command::LoadBalancePreview { profile_id, group },
                )
                .await;
                LbReply::Previewed(session, revision, result.map_err(format_err))
            },
            |reply| Message::LoadBalanceReply(Box::new(reply)),
        )
    }

    pub(super) fn handle_lb_action(&mut self, action: &str, value: &str) -> Task<Message> {
        if action == "close" {
            self.lb_editor = None;
            return Task::none();
        }
        if action == "apply" {
            return self.apply_lb_editor();
        }
        let Some(editor) = self.lb_editor.as_mut() else {
            return Task::none();
        };
        if editor.saving {
            return Task::none();
        }
        editor.error.clear();
        let mut need_preview = false;
        match action {
            "new-group" => {
                let mut group = CrossSubLoadBalanceGroup {
                    id: Uuid::new_v4(),
                    name: format!("跨订阅均衡 {}", editor.groups.len() + 1),
                    sources: self
                        .profiles
                        .iter()
                        .filter(|p| !p.is_default())
                        .take(2)
                        .map(|p| p.id.clone())
                        .collect(),
                    health_policy: LbHealthPolicyConfig::default(),
                    ..Default::default()
                };
                if group.sources.is_empty() && !self.profiles.is_empty() {
                    group.sources.push(editor.profile_id.clone());
                }
                let id = group.id;
                editor.groups.push(group);
                editor.selected_id = Some(id);
                editor.sync_numeric_buffers();
                editor.revision = editor.revision.saturating_add(1);
                need_preview = true;
            }
            "select-group" => {
                if let Ok(id) = Uuid::parse_str(value)
                    && editor.groups.iter().any(|g| g.id == id)
                {
                    let _ = editor.apply_numeric_buffers();
                    editor.selected_id = Some(id);
                    editor.sync_numeric_buffers();
                    editor.revision = editor.revision.saturating_add(1);
                    need_preview = true;
                }
            }
            "delete-group" => {
                if let Some(selected_id) = editor.selected_id {
                    editor.groups.retain(|g| g.id != selected_id);
                    editor.selected_id = editor.groups.first().map(|g| g.id);
                    editor.sync_numeric_buffers();
                    editor.revision = editor.revision.saturating_add(1);
                    need_preview = true;
                }
            }
            "name" => {
                if let Some(group) = editor.selected_group_mut() {
                    group.name = value.to_owned();
                    editor.revision = editor.revision.saturating_add(1);
                    need_preview = true;
                }
            }
            "strategy" => {
                if let Ok(strategy) = LbStrategy::from_wire(value)
                    && let Some(group) = editor.selected_group_mut()
                {
                    group.strategy = strategy;
                    editor.revision = editor.revision.saturating_add(1);
                }
            }
            "include" => {
                if let Some(group) = editor.selected_group_mut() {
                    group.include_filter = value.to_owned();
                    editor.revision = editor.revision.saturating_add(1);
                    need_preview = true;
                }
            }
            "exclude" => {
                if let Some(group) = editor.selected_group_mut() {
                    group.exclude_filter = value.to_owned();
                    editor.revision = editor.revision.saturating_add(1);
                    need_preview = true;
                }
            }
            "toggle-source" => {
                if let Some(group) = editor.selected_group_mut() {
                    if let Some(pos) = group.sources.iter().position(|id| id == value) {
                        group.sources.remove(pos);
                    } else {
                        group.sources.push(value.to_owned());
                    }
                    editor.revision = editor.revision.saturating_add(1);
                    need_preview = true;
                }
            }
            "toggle-attach" => {
                if let Some(group) = editor.selected_group_mut() {
                    if let Some(pos) = group.attach_to_groups.iter().position(|g| g == value) {
                        group.attach_to_groups.remove(pos);
                    } else {
                        group.attach_to_groups.push(value.to_owned());
                    }
                    editor.revision = editor.revision.saturating_add(1);
                    need_preview = true;
                }
            }
            "probe-url" => {
                if let Some(group) = editor.selected_group_mut() {
                    group.health_policy.url = value.to_owned();
                    editor.revision = editor.revision.saturating_add(1);
                }
            }
            "expected-status" => {
                if let Some(group) = editor.selected_group_mut() {
                    group.health_policy.expected_status = value.to_owned();
                    editor.revision = editor.revision.saturating_add(1);
                }
            }
            "interval" => {
                editor.interval_text = value.to_owned();
                editor.revision = editor.revision.saturating_add(1);
            }
            "timeout" => {
                editor.timeout_text = value.to_owned();
                editor.revision = editor.revision.saturating_add(1);
            }
            "confirm-delay" => {
                editor.confirm_delay_text = value.to_owned();
                editor.revision = editor.revision.saturating_add(1);
            }
            "lazy" => {
                if let Some(group) = editor.selected_group_mut() {
                    group.health_policy.lazy = value == "true";
                    editor.revision = editor.revision.saturating_add(1);
                }
            }
            "failover" => {
                if let Some(group) = editor.selected_group_mut() {
                    group.health_policy.dial_failover = value == "true";
                    editor.revision = editor.revision.saturating_add(1);
                }
            }
            "preview" => {
                need_preview = true;
            }
            _ => {}
        }
        if need_preview {
            self.request_lb_preview()
        } else {
            Task::none()
        }
    }

    pub(super) fn apply_lb_editor(&mut self) -> Task<Message> {
        let Some(editor) = self.lb_editor.as_mut() else {
            return Task::none();
        };
        if editor.saving {
            return Task::none();
        }
        if let Err(error) = editor.apply_numeric_buffers() {
            editor.error = error;
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let session = editor.session;
        let profile_id = editor.profile_id.clone();
        let groups = editor.groups.clone();
        editor.saving = true;
        editor.busy = true;
        editor.error.clear();
        self.load_balance_reloading = self.snapshot.running
            && self.settings.active_profile.as_deref() == Some(profile_id.as_str());
        Task::perform(
            async move {
                let result = desktop_load_balance_request::<serde_json::Value>(
                    &engine,
                    Command::LoadBalanceSave { profile_id, groups },
                )
                .await
                .map(|_| ());
                LbReply::Saved(session, result.map_err(format_err))
            },
            |reply| Message::LoadBalanceReply(Box::new(reply)),
        )
    }

    pub(super) fn open_group_health(&mut self, group_name: &str) -> Task<Message> {
        if group_name.is_empty() || self.exiting {
            return Task::none();
        }
        let session = Uuid::new_v4();
        self.confirmation = None;
        self.profile_editor = None;
        self.profile_extension = None;
        self.lb_editor = None;
        let auto_proxy = self
            .snapshot
            .proxies
            .proxies
            .get(group_name)
            .filter(|proxy| proxy.kind == "Auto")
            .cloned();
        let is_auto = auto_proxy.is_some();
        let has_engine = self.engine.is_some();
        self.group_health = Some(GroupHealthViewer {
            session,
            group: group_name.to_owned(),
            is_auto,
            busy: has_engine,
            snapshot: auto_proxy.map(GroupHealthSnapshotKind::Auto),
            error: String::new(),
        });
        if is_auto {
            self.fetch_auto_group_health(session, group_name.to_owned())
        } else {
            self.fetch_group_health(session, group_name.to_owned())
        }
    }

    fn fetch_auto_group_health(&self, session: Uuid, group: String) -> Task<Message> {
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        Task::perform(
            async move {
                let api = engine.lock().await.api.clone();
                let result = api.proxy_nodes(&group).await;
                LbReply::AutoHealthLoaded(session, result.map_err(format_err))
            },
            |reply| Message::LoadBalanceReply(Box::new(reply)),
        )
    }

    fn fetch_group_health(&self, session: Uuid, group: String) -> Task<Message> {
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        Task::perform(
            async move {
                let result =
                    desktop_load_balance_request(&engine, Command::GroupHealth { group }).await;
                LbReply::HealthLoaded(session, result.map_err(format_err))
            },
            |reply| Message::LoadBalanceReply(Box::new(reply)),
        )
    }

    pub(super) fn handle_group_health_refresh(&mut self) -> Task<Message> {
        let Some(viewer) = self.group_health.as_mut() else {
            return Task::none();
        };
        if viewer.busy || self.engine.is_none() {
            return Task::none();
        }
        viewer.busy = true;
        viewer.error.clear();
        let session = viewer.session;
        let group = viewer.group.clone();
        if viewer.is_auto {
            self.fetch_auto_group_health(session, group)
        } else {
            self.fetch_group_health(session, group)
        }
    }

    pub(super) fn handle_group_health_retest(&mut self, source: &str, name: &str) -> Task<Message> {
        let Some(viewer) = self.group_health.as_mut() else {
            return Task::none();
        };
        if viewer.busy {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        viewer.busy = true;
        viewer.error.clear();
        let session = viewer.session;
        let group = viewer.group.clone();
        if viewer.is_auto {
            let member = (!name.is_empty()).then(|| name.to_owned());
            return Task::perform(
                async move {
                    let api = engine.lock().await.api.clone();
                    let result = async {
                        if let Some(member) = member {
                            api.delay(&member).await?;
                        } else {
                            api.delay_group(&group).await?;
                        }
                        api.proxy_nodes(&group).await
                    }
                    .await;
                    LbReply::AutoHealthLoaded(session, result.map_err(format_err))
                },
                |reply| Message::LoadBalanceReply(Box::new(reply)),
            );
        }
        let source = (!source.is_empty()).then(|| source.to_owned());
        let member = (!name.is_empty()).then(|| name.to_owned());
        Task::perform(
            async move {
                let result = desktop_load_balance_request(
                    &engine,
                    Command::GroupHealthRetest {
                        group,
                        source,
                        member,
                    },
                )
                .await;
                LbReply::HealthRetested(session, result.map_err(format_err))
            },
            |reply| Message::LoadBalanceReply(Box::new(reply)),
        )
    }

    pub(super) fn handle_lb_reply(&mut self, reply: LbReply) -> Task<Message> {
        match reply {
            LbReply::Previewed(session, revision, result) => {
                let Some(editor) = self.lb_editor.as_mut().filter(|e| e.session == session) else {
                    return Task::none();
                };
                if editor.revision == revision {
                    editor.busy = false;
                    match result {
                        Ok(preview) => {
                            editor.preview = Some(preview);
                            editor.preview_revision = revision;
                        }
                        Err(err) => {
                            editor.error = err;
                        }
                    }
                }
            }
            LbReply::Saved(session, result) => {
                self.load_balance_reloading = false;
                let Some(editor) = self.lb_editor.as_mut().filter(|e| e.session == session) else {
                    return Task::none();
                };
                editor.saving = false;
                editor.busy = false;
                match result {
                    Ok(()) => {
                        self.lb_editor = None;
                        self.show_notice(
                            self.presentation_language
                                .text(
                                    "已保存并应用跨订阅负载均衡策略组",
                                    "Cross-subscription load-balance groups saved and applied",
                                )
                                .into(),
                            false,
                        );
                        return self.dispatch(Action::Refresh);
                    }
                    Err(err) => {
                        editor.error = err;
                    }
                }
            }
            LbReply::HealthLoaded(session, result) => {
                let Some(viewer) = self.group_health.as_mut().filter(|v| v.session == session)
                else {
                    return Task::none();
                };
                viewer.busy = false;
                match result {
                    Ok(snapshot) => {
                        viewer.snapshot = snapshot.map(GroupHealthSnapshotKind::LoadBalance);
                    }
                    Err(err) => viewer.error = err,
                }
            }
            LbReply::HealthRetested(session, result) => {
                let Some(viewer) = self.group_health.as_mut().filter(|v| v.session == session)
                else {
                    return Task::none();
                };
                viewer.busy = false;
                match result {
                    Ok(snapshot) => {
                        viewer.snapshot = Some(GroupHealthSnapshotKind::LoadBalance(snapshot));
                    }
                    Err(err) => viewer.error = err,
                }
            }
            LbReply::AutoHealthLoaded(session, result) => {
                let Some(viewer) = self.group_health.as_mut().filter(|v| v.session == session)
                else {
                    return Task::none();
                };
                viewer.busy = false;
                match result {
                    Ok(proxy) => {
                        viewer.snapshot = Some(GroupHealthSnapshotKind::Auto(proxy));
                    }
                    Err(err) => viewer.error = err,
                }
            }
        }
        Task::none()
    }
}
