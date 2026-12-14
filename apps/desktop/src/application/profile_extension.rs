use super::*;
use peko_client_core::config::profile_extensions::{
    CustomProfile, ExtensionMode, GroupEdit, GroupKind, MAX_SCRIPT_BYTES, ProfileExtension,
    ProviderRef, ProviderSource, ScriptApproval, ScriptDraft, StandardExtension,
};
use peko_client_runtime::{
    control::{Command, desktop_profile_extension_request},
    engine::{ProfileExtensionDocument, ProfileExtensionPreviewResult},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Structure {
    standard: StandardExtension,
    custom: Option<CustomProfile>,
}

pub(super) struct Editor {
    pub profile_id: String,
    session: Uuid,
    revision: u64,
    pub document: Option<ProfileExtensionDocument>,
    pub preview: Option<ProfileExtensionPreviewResult>,
    pub script: Option<ScriptDraft>,
    pub busy: bool,
    pub error: String,
}

impl Editor {
    pub(super) fn new(profile_id: String) -> Self {
        Self {
            profile_id,
            session: Uuid::new_v4(),
            revision: 0,
            document: None,
            preview: None,
            script: None,
            busy: true,
            error: String::new(),
        }
    }

    pub(super) fn load(&mut self, document: ProfileExtensionDocument) {
        self.document = Some(document);
        self.busy = false;
    }

    pub(super) fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn editable(&self) -> bool {
        !self.busy
            && self
                .document
                .as_ref()
                .is_some_and(|document| document.editable)
    }

    pub(super) fn edited(&mut self) -> Option<String> {
        self.revision = self.revision.saturating_add(1);
        self.error.clear();
        self.preview.take().map(|preview| preview.sha256)
    }

    pub(super) fn accept_preview(
        &mut self,
        revision: u64,
        preview: ProfileExtensionPreviewResult,
    ) -> bool {
        if self.revision != revision
            || !self.document.as_ref().is_some_and(|document| {
                document.editable && document.base_revision == preview.base_revision
            })
        {
            return false;
        }
        self.preview = Some(preview);
        true
    }

    pub(super) fn apply_request(&self) -> Option<Command> {
        let document = self.document.as_ref()?;
        let preview = self.preview.as_ref()?;
        if !self.editable() || document.base_revision != preview.base_revision {
            return None;
        }
        Some(Command::ProfileExtensionApply {
            profile_id: self.profile_id.clone(),
            draft: document.draft.clone(),
            expected: preview.base_revision,
            preview_sha256: preview.sha256.clone(),
        })
    }
}

#[derive(Debug, Clone)]
pub(super) enum Reply {
    Opened(Result<ProfileExtensionDocument, String>),
    Previewed(u64, Result<ProfileExtensionPreviewResult, String>),
    Fetched(Result<ScriptDraft, String>),
    Approved(ScriptApproval, Result<(), String>),
    Copied(Result<(), String>),
    Applied(String, Result<(), String>),
}

fn error(error: anyhow::Error) -> String {
    error.to_string()
}

pub(super) fn approval(script: &ScriptDraft) -> ScriptApproval {
    ScriptApproval {
        script_id: script.id,
        content_sha256: script.content_sha256.clone(),
    }
}

pub(super) fn script_approval_key(script: &ScriptDraft) -> String {
    format!("{}:{}", script.id, script.content_sha256)
}

fn structure(raw: &str) -> anyhow::Result<Structure> {
    anyhow::ensure!(raw.len() <= MAX_SCRIPT_BYTES, "扩展配置超过 1 MiB");
    let value = peko_client_core::config::rule_sets::parse_managed_yaml(raw)
        .map_err(|_| anyhow::anyhow!("扩展选项不是有效的 YAML 或 JSON"))?;
    anyhow::ensure!(value.is_mapping(), "扩展选项需要映射");
    yaml_serde::from_value(value).map_err(|_| anyhow::anyhow!("扩展选项的字段或类型无效"))
}

fn mode(value: &str) -> Option<ExtensionMode> {
    match value {
        "standard" => Some(ExtensionMode::Standard),
        "script" => Some(ExtensionMode::Script),
        "combined" => Some(ExtensionMode::Combined),
        _ => None,
    }
}

pub(super) fn mode_key(mode: ExtensionMode) -> &'static str {
    match mode {
        ExtensionMode::Standard => "standard",
        ExtensionMode::Script => "script",
        ExtensionMode::Combined => "combined",
    }
}

fn add_source(draft: &mut ProfileExtension, label: String, source: ProviderSource) -> bool {
    let custom = draft.custom.get_or_insert_with(|| CustomProfile {
        providers: Vec::new(),
        groups: Vec::new(),
        dialers: Default::default(),
    });
    if custom
        .providers
        .iter()
        .any(|provider| provider.source == source)
    {
        return false;
    }
    let id = Uuid::new_v4();
    custom.providers.push(ProviderRef { id, label, source });
    if custom.groups.is_empty() {
        custom.groups.push(GroupEdit {
            name: "Sources".into(),
            kind: GroupKind::Select,
            proxies: Vec::new(),
            providers: Vec::new(),
            health_check: None,
        });
    }
    custom.groups[0].providers.push(id.to_string());
    true
}

fn remove_source(draft: &mut ProfileExtension, value: &str) -> bool {
    let Some(custom) = &mut draft.custom else {
        return false;
    };
    let Ok(id) = Uuid::parse_str(value) else {
        return false;
    };
    let count = custom.providers.len();
    custom.providers.retain(|source| source.id != id);
    if custom.providers.len() == count {
        return false;
    }
    if custom.providers.is_empty() {
        draft.custom = None;
        return true;
    }
    let key = format!("] {id}");
    for group in &mut custom.groups {
        group
            .providers
            .retain(|source| Uuid::parse_str(source).ok() != Some(id));
        group.proxies.retain(|member| !member.ends_with(&key));
    }
    custom
        .dialers
        .retain(|node, target| !node.ends_with(&key) && !target.ends_with(&key));
    true
}

pub(super) fn summary(preview: &ProfileExtensionPreviewResult, language: Language) -> String {
    let lines = [
        (language.text("新增", "Added"), &preview.diff.added),
        (language.text("移除", "Removed"), &preview.diff.removed),
        (language.text("修改", "Changed"), &preview.diff.changed),
    ];
    let mut items = lines
        .into_iter()
        .flat_map(|(label, rows)| rows.iter().map(move |row| format!("{label}  {row}")))
        .peekable();
    if items.peek().is_none() {
        return language
            .text("配置内容没有差异", "No configuration differences")
            .into();
    }
    items.collect::<Vec<_>>().join("\n")
}

pub(super) fn translated_error(detail: &str, language: Language) -> String {
    match detail {
        "扩展配置超过 1 MiB" => language
            .text(detail, "The extension policy exceeds 1 MiB")
            .into(),
        "扩展选项不是有效的 YAML 或 JSON" => language
            .text(detail, "The extension options are not valid YAML or JSON")
            .into(),
        "扩展选项需要映射" => language
            .text(detail, "The extension options must be a mapping")
            .into(),
        "扩展选项的字段或类型无效" => language
            .text(
                detail,
                "The extension options have an invalid field or type",
            )
            .into(),
        "订阅扩展预览已失效，请重新预览" => language
            .text(
                detail,
                "The extension preview expired. Reload it and preview again.",
            )
            .into(),
        "订阅扩展候选未通过内核校验" => language
            .text(detail, "The core rejected the extension preview")
            .into(),
        _ => peko_client_core::error_message::localize(detail, language).into_owned(),
    }
}

impl App {
    pub(super) fn close_profile_extension(&mut self) -> Task<Message> {
        let sha = self
            .profile_extension
            .take()
            .and_then(|editor| editor.preview.map(|preview| preview.sha256));
        self.cancel_extension_preview(sha)
    }

    fn cancel_extension_preview(&self, sha: Option<String>) -> Task<Message> {
        let (Some(engine), Some(preview_sha256)) = (self.engine.clone(), sha) else {
            return Task::none();
        };
        Task::perform(
            async move {
                let _ = desktop_profile_extension_request::<Value>(
                    &engine,
                    Command::ProfileExtensionCancel { preview_sha256 },
                )
                .await;
            },
            |_| Message::Noop,
        )
    }

    fn open_profile_extension(&mut self, id: &str) -> Task<Message> {
        if self.page != Page::Profiles
            || self.working
            || self.exiting
            || self.confirmation.is_some()
            || !self
                .profiles
                .iter()
                .any(|profile| profile.id == id && !profile.is_default())
        {
            return Task::none();
        }
        self.import_open = false;
        self.reset_edit_age_key();
        self.profile_editor = None;
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let closing = self.close_profile_extension();
        let editor = Editor::new(id.into());
        let session = editor.session;
        let profile_id = editor.profile_id.clone();
        self.profile_extension = Some(editor);
        Task::batch([
            closing,
            Task::perform(
                async move {
                    let result = desktop_profile_extension_request(
                        &engine,
                        Command::ProfileExtensionShow { profile_id },
                    )
                    .await;
                    Reply::Opened(result.map_err(error))
                },
                move |reply| Message::ProfileExtensionReply(session, reply),
            ),
        ])
    }

    pub(super) fn profile_extension_intent(&mut self, action: &str, value: &str) -> Task<Message> {
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            return Task::none();
        }
        if action == "open" {
            return self.open_profile_extension(value);
        }
        if action == "reload" {
            let Some(id) = self
                .profile_extension
                .as_ref()
                .map(|editor| editor.profile_id.clone())
            else {
                return Task::none();
            };
            return self.open_profile_extension(&id);
        }
        let Some(editor) = self
            .profile_extension
            .as_mut()
            .filter(|editor| editor.editable())
        else {
            return Task::none();
        };
        let language = self.presentation_language;
        let session = editor.session;
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let document = editor.document.as_mut().expect("editable document");
        let draft = &mut document.draft;
        match action {
            "mode" => {
                let Some(mode) = mode(value) else {
                    return Task::none();
                };
                if draft.mode == mode {
                    return Task::none();
                }
                draft.mode = mode;
            }
            "include" | "exclude" => {
                let field = if action == "include" {
                    &mut draft.standard.include
                } else {
                    &mut draft.standard.exclude
                };
                let replacement = (!value.is_empty()).then(|| value.to_owned());
                if *field == replacement {
                    return Task::none();
                }
                *field = replacement;
            }
            "structure" => match structure(value) {
                Ok(options) => {
                    draft.standard = options.standard;
                    draft.custom = options.custom;
                }
                Err(failure) => {
                    editor.error = error(failure);
                    return Task::none();
                }
            },
            "copy-structure" => {
                let result = yaml_serde::to_string(&Structure {
                    standard: draft.standard.clone(),
                    custom: draft.custom.clone(),
                });
                return match result {
                    Ok(text) => copy_review(session, text),
                    Err(_) => {
                        editor.error = language
                            .text("无法导出扩展选项", "Could not export the extension options")
                            .into();
                        Task::none()
                    }
                };
            }
            "source-profile" => {
                let Some(profile) = self.profiles.iter().find(|profile| {
                    profile.id == value && profile.id != editor.profile_id && !profile.is_default()
                }) else {
                    return Task::none();
                };
                if !add_source(
                    draft,
                    profile.name.clone(),
                    ProviderSource::ProfileSnapshot {
                        profile_id: value.into(),
                    },
                ) {
                    return Task::none();
                }
            }
            "source-https" => {
                let url = match value.trim().parse::<reqwest::Url>() {
                    Ok(url) if url.scheme() == "https" && url.has_host() => url,
                    _ => {
                        editor.error = language
                            .text("来源需要 HTTPS 地址", "Enter an HTTPS source URL")
                            .into();
                        return Task::none();
                    }
                };
                let label = url.host_str().unwrap_or("").to_owned();
                if !add_source(draft, label, ProviderSource::Https { url }) {
                    return Task::none();
                }
            }
            "source-remove" => {
                if !remove_source(draft, value) {
                    return Task::none();
                }
            }
            "script-paste" => {
                if value.is_empty() || value.len() > MAX_SCRIPT_BYTES {
                    editor.error = language
                        .text(
                            "请提供 1 MiB 以内的脚本草稿",
                            "Enter a script draft under 1 MiB",
                        )
                        .into();
                    return Task::none();
                }
                let id = editor
                    .script
                    .as_ref()
                    .map(|draft| draft.id)
                    .or_else(|| draft.script.as_ref().map(|approval| approval.script_id))
                    .unwrap_or_else(Uuid::new_v4);
                editor.script = Some(ScriptDraft {
                    id,
                    source: value.into(),
                    origin: None,
                    content_sha256: peko_client_core::file_hash::hex(Sha256::digest(
                        value.as_bytes(),
                    )),
                });
                let sha = editor.edited();
                return self.cancel_extension_preview(sha);
            }
            "script-fetch" => {
                let url = value.trim().to_owned();
                let script_id = editor
                    .script
                    .as_ref()
                    .map(|draft| draft.id)
                    .or_else(|| draft.script.as_ref().map(|approval| approval.script_id));
                let sha = editor.edited();
                editor.busy = true;
                let fetch = Task::perform(
                    async move {
                        let result = desktop_profile_extension_request(
                            &engine,
                            Command::ProfileScriptFetch { url, script_id },
                        )
                        .await;
                        Reply::Fetched(result.map_err(error))
                    },
                    move |reply| Message::ProfileExtensionReply(session, reply),
                );
                return Task::batch([self.cancel_extension_preview(sha), fetch]);
            }
            "script-copy" => {
                let Some(script) = editor.script.as_ref() else {
                    return Task::none();
                };
                return copy_review(session, script.source.clone());
            }
            "script-approve" => {
                let Some(script) = editor
                    .script
                    .as_ref()
                    .filter(|draft| script_approval_key(draft) == value)
                    .cloned()
                else {
                    return Task::none();
                };
                editor.busy = true;
                editor.error.clear();
                let approval = approval(&script);
                return Task::perform(
                    async move {
                        let result = desktop_profile_extension_request::<Value>(
                            &engine,
                            Command::ProfileScriptSave { draft: script },
                        )
                        .await;
                        Reply::Approved(approval, result.map(|_| ()).map_err(error))
                    },
                    move |reply| Message::ProfileExtensionReply(session, reply),
                );
            }
            "preview" => {
                if draft.mode != ExtensionMode::Standard
                    && (draft.script.is_none()
                        || editor
                            .script
                            .as_ref()
                            .is_some_and(|script| draft.script.as_ref() != Some(&approval(script))))
                {
                    editor.error = language
                        .text(
                            "请先批准当前脚本草稿的摘要",
                            "Approve the digest of the current script draft before previewing",
                        )
                        .into();
                    return Task::none();
                }
                let command = Command::ProfileExtensionPreview {
                    profile_id: editor.profile_id.clone(),
                    draft: draft.clone(),
                    expected: document.base_revision,
                };
                let revision = editor.revision();
                editor.preview = None;
                editor.busy = true;
                editor.error.clear();
                return Task::perform(
                    async move {
                        let result = desktop_profile_extension_request(&engine, command).await;
                        Reply::Previewed(revision, result.map_err(error))
                    },
                    move |reply| Message::ProfileExtensionReply(session, reply),
                );
            }
            "apply" => {
                let Some(command) = editor.apply_request() else {
                    return Task::none();
                };
                let sha = editor.preview.take().expect("available preview").sha256;
                let profile_id = editor.profile_id.clone();
                editor.busy = true;
                editor.error.clear();
                self.profile_extension_reloading = self.snapshot.running
                    && self.settings.active_profile.as_deref() == Some(profile_id.as_str());
                return Task::perform(
                    async move {
                        let result =
                            desktop_profile_extension_request::<Value>(&engine, command).await;
                        Reply::Applied(sha, result.map(|_| ()).map_err(error))
                    },
                    move |reply| Message::ProfileExtensionReply(session, reply),
                );
            }
            _ => return Task::none(),
        }
        let sha = editor.edited();
        self.cancel_extension_preview(sha)
    }

    pub(super) fn profile_extension_reply(&mut self, session: Uuid, reply: Reply) -> Task<Message> {
        if matches!(&reply, Reply::Applied(..)) {
            self.profile_extension_reloading = false;
        }
        let Some(editor) = self
            .profile_extension
            .as_mut()
            .filter(|editor| editor.session == session)
        else {
            return match reply {
                Reply::Previewed(_, Ok(preview)) => {
                    self.cancel_extension_preview(Some(preview.sha256))
                }
                Reply::Applied(_, Ok(())) => self.profile_extension_applied(),
                Reply::Applied(sha, Err(failure)) => {
                    self.show_notice(translated_error(&failure, self.presentation_language), true);
                    self.cancel_extension_preview(Some(sha))
                }
                _ => Task::none(),
            };
        };
        if !matches!(&reply, Reply::Copied(_)) {
            editor.busy = false;
        }
        match reply {
            Reply::Opened(Ok(document)) => editor.load(document),
            Reply::Previewed(revision, Ok(preview)) => {
                let sha = preview.sha256.clone();
                if self.settings.claude_protection.is_some()
                    || self.claude.protection_pending.is_some()
                    || !editor.accept_preview(revision, preview)
                {
                    return self.cancel_extension_preview(Some(sha));
                }
            }
            Reply::Fetched(Ok(script)) => editor.script = Some(script),
            Reply::Approved(approval, Ok(())) => {
                if let Some(document) = editor.document.as_mut() {
                    document.draft.script = Some(approval);
                }
                let sha = editor.edited();
                return self.cancel_extension_preview(sha);
            }
            Reply::Copied(Ok(())) => {
                self.show_notice(
                    self.presentation_language.text("已复制", "Copied").into(),
                    false,
                );
            }
            Reply::Applied(_, Ok(())) => {
                self.profile_extension = None;
                return self.profile_extension_applied();
            }
            Reply::Applied(sha, Err(failure)) => {
                editor.error = failure;
                return self.cancel_extension_preview(Some(sha));
            }
            Reply::Opened(Err(failure))
            | Reply::Previewed(_, Err(failure))
            | Reply::Fetched(Err(failure))
            | Reply::Approved(_, Err(failure))
            | Reply::Copied(Err(failure)) => editor.error = failure,
        }
        Task::none()
    }

    fn profile_extension_applied(&mut self) -> Task<Message> {
        self.show_notice(
            self.presentation_language
                .text("已应用订阅扩展", "Subscription extension applied")
                .into(),
            false,
        );
        self.dispatch(Action::Refresh)
    }
}

fn copy_review(session: Uuid, text: String) -> Task<Message> {
    desktop_runtime::native::call(move |host| {
        Message::ProfileExtensionReply(
            session,
            Reply::Copied(
                host.write_clipboard(text)
                    .map_err(|error| error.to_string()),
            ),
        )
    })
}
