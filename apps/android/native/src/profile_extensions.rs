use super::{
    AndroidProfileExtensions, AndroidWindow, SelectOption, Session, Update, core, language_ui,
};
use anyhow::{Context, Result};
use core::config::{
    Language,
    profile_extensions::{
        CustomProfile, ExtensionDiff, ExtensionMode, MAX_SCRIPT_BYTES, ProfileExtension,
        ScriptApproval, StandardExtension,
    },
};
use peko_mobile_runtime::profile_extensions::{
    DownloadedProfileScript, PreparedProfileExtension, PreviewExpired, download_profile_script,
};
use serde::{Deserialize, Serialize};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::{sync::mpsc, task::JoinHandle};

const MAX_DRAFT_BYTES: usize = 1024 * 1024;

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Fields {
    standard: StandardExtension,
    #[serde(skip_serializing_if = "Option::is_none")]
    custom: Option<CustomProfile>,
}

enum Action {
    Open,
    Edited {
        script: bool,
        close: bool,
    },
    Download(String),
    Approve(String),
    Preview {
        yaml: String,
        mode: ExtensionMode,
        script: String,
        version: String,
        approval: String,
    },
    Apply(String),
}

#[derive(Clone)]
struct Revision {
    latest: Arc<AtomicU64>,
    number: u64,
}

impl Revision {
    fn valid(&self) -> bool {
        self.latest.load(Ordering::Acquire) == self.number
    }

    fn present(
        &self,
        weak: &slint::Weak<AndroidWindow>,
        change: impl FnOnce(&AndroidProfileExtensions<'_>, Language) + Send + 'static,
    ) {
        let revision = self.clone();
        let _ = weak.upgrade_in_event_loop(move |ui| {
            if revision.valid() {
                let data = ui.global::<AndroidProfileExtensions>();
                data.set_busy(false);
                change(&data, language_ui::current(&ui));
            }
        });
    }

    fn fail(&self, weak: &slint::Weak<AndroidWindow>, notice: Notice) {
        self.present(weak, move |editor, language| {
            editor.set_error(true);
            editor.set_status(notice.render(language).into());
        });
    }
}

pub(super) struct Request {
    revision: Revision,
    id: String,
    action: Action,
}

enum Completion {
    Download(Result<DownloadedProfileScript>),
    Preview(Result<Box<PreparedProfileExtension>>),
}

pub(super) struct Outcome {
    revision: Revision,
    completed: Completion,
}

#[derive(Default)]
pub(super) struct Editor {
    approval: Option<ScriptApproval>,
    downloaded: Option<DownloadedProfileScript>,
    prepared: Option<PreparedProfileExtension>,
    job: Option<JoinHandle<()>>,
}

impl Drop for Editor {
    fn drop(&mut self) {
        if let Some(job) = self.job.take() {
            job.abort();
        }
    }
}

enum Notice {
    Open,
    Protected,
    Download,
    Approve,
    ScriptChanged,
    Draft(Option<usize>),
    Preview,
    Expired,
    Apply,
}

impl Notice {
    fn render(self, language: Language) -> String {
        let message = match self {
            Self::Open => language.text("无法打开订阅扩展", "Could not open profile extensions"),
            Self::Protected => language.text("保护开启或正在切换，请稍后再试。", "Protection is enabled or changing. Try again when it is off."),
            Self::Download => language.text("无法下载脚本，请检查 HTTPS 地址、UTF-8 编码和 1 MiB 大小限制。", "Could not download the script. Check the HTTPS address, UTF-8 encoding, and 1 MiB limit."),
            Self::Approve => language.text("无法批准脚本，请检查内容和大小。", "Could not approve the script. Check its content and size."),
            Self::ScriptChanged => language.text("脚本内容或批准版本已变更，请重新核对和批准。", "Review and approve the script again. Its contents or approved version changed."),
            Self::Draft(Some(line)) => return match language {
                Language::English => format!("Check line {line} of the extension YAML."),
                _ => format!("请检查扩展 YAML 的第 {line} 行。"),
            },
            Self::Draft(None) => language.text("请检查标准扩展或自建配置的字段。", "Check the fields in the standard or custom profile YAML."),
            Self::Preview => language.text("预览失败，请检查节点来源、策略引用及脚本。", "Preview failed. Check the node sources, policy references, and approved script."),
            Self::Expired => language.text("订阅、设置或内核状态已变更，请重新预览。", "The profile, settings, or core state changed. Preview again."),
            Self::Apply => language.text("扩展应用失败，请检查客户端状态。", "Could not apply the extension. Check the client status."),
        };
        message.into()
    }
}

pub(super) fn bind(ui: &AndroidWindow) -> mpsc::Receiver<Request> {
    let (sender, receive) = mpsc::channel(8);
    let latest = Arc::new(AtomicU64::new(0));
    let weak = ui.as_weak();
    ui.global::<AndroidProfileExtensions>()
        .on_command(move |command, value| {
            let Some(ui) = weak.upgrade() else { return };
            let data = ui.global::<AndroidProfileExtensions>();
            let action = match command.as_str() {
                "open" | "close" => {
                    data.set_profile(value.clone());
                    data.set_loaded(false);
                    data.set_yaml("".into());
                    data.set_mode("standard".into());
                    data.set_sources(ModelRc::default());
                    data.set_local_source("".into());
                    data.set_script_url("".into());
                    data.set_script("".into());
                    clear_approval(&data);
                    if command == "open" {
                        Action::Open
                    } else {
                        Action::Edited {
                            script: true,
                            close: true,
                        }
                    }
                }
                "edited" | "edited-script" => {
                    let script = command == "edited-script";
                    if script {
                        clear_approval(&data);
                    }
                    Action::Edited {
                        script,
                        close: false,
                    }
                }
                "download" => Action::Download(data.get_script_url().to_string()),
                "approve" => {
                    let source = data.get_script();
                    if source.len() > MAX_SCRIPT_BYTES {
                        input_error(&ui, &data, Notice::Approve);
                        return;
                    }
                    Action::Approve(source.to_string())
                }
                "preview" => {
                    let yaml = data.get_yaml();
                    let script = data.get_script();
                    let mode = parse_mode(data.get_mode().as_str());
                    if yaml.len() > MAX_DRAFT_BYTES {
                        input_error(&ui, &data, Notice::Draft(None));
                        return;
                    }
                    if mode != ExtensionMode::Standard && script.len() > MAX_SCRIPT_BYTES {
                        input_error(&ui, &data, Notice::Approve);
                        return;
                    }
                    Action::Preview {
                        yaml: yaml.to_string(),
                        mode,
                        script: if mode == ExtensionMode::Standard {
                            String::new()
                        } else {
                            script.to_string()
                        },
                        version: data.get_script_id().to_string(),
                        approval: data.get_script_digest().to_string(),
                    }
                }
                "apply" if !value.is_empty() && value == data.get_ticket() => {
                    Action::Apply(value.to_string())
                }
                _ => return,
            };
            let number = latest.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            let revision = Revision {
                latest: latest.clone(),
                number,
            };
            data.set_ticket("".into());
            if !matches!(action, Action::Apply(_)) {
                data.set_summary("".into());
            }
            data.set_status("".into());
            data.set_error(false);
            data.set_busy(!matches!(action, Action::Edited { .. }));
            if sender
                .try_send(Request {
                    revision,
                    id: data.get_profile().to_string(),
                    action,
                })
                .is_err()
            {
                data.set_busy(false);
                input_error(&ui, &data, Notice::Expired);
            }
        });
    receive
}

fn clear_approval(data: &AndroidProfileExtensions<'_>) {
    data.set_script_id("".into());
    data.set_script_digest("".into());
}

fn input_error(ui: &AndroidWindow, data: &AndroidProfileExtensions<'_>, notice: Notice) {
    data.set_error(true);
    data.set_status(notice.render(language_ui::current(ui)).into());
}

impl Editor {
    pub(super) fn run(
        &mut self,
        session: &mut Session,
        request: Request,
        protection_pending: bool,
        weak: &slint::Weak<AndroidWindow>,
        updates: &mpsc::Sender<Update>,
    ) -> bool {
        let Request {
            revision,
            id,
            action,
        } = request;
        if !revision.valid() {
            return false;
        }
        if let Some(job) = self.job.take() {
            job.abort();
        }
        let ready = self.prepared.take();
        if !matches!(action, Action::Edited { .. } | Action::Open)
            && (protection_pending || session.settings.require_mutable().is_err())
        {
            revision.fail(weak, Notice::Protected);
            return false;
        }
        match action {
            Action::Open => self.open(session, &id, &revision, weak),
            Action::Edited { script, close } => {
                if script {
                    self.approval = None;
                }
                if close {
                    self.downloaded = None;
                }
            }
            Action::Download(url) => {
                let routes = session.profile_extension_routes();
                let updates = updates.clone();
                self.job = Some(tokio::spawn(async move {
                    let completed =
                        Completion::Download(download_profile_script(&url, &routes).await);
                    let _ = updates
                        .send(Update::ProfileExtensionFinished(Outcome {
                            revision,
                            completed,
                        }))
                        .await;
                }));
            }
            Action::Approve(source) => {
                let origin = self
                    .downloaded
                    .as_ref()
                    .filter(|downloaded| downloaded.source == source)
                    .map(|downloaded| downloaded.origin.clone());
                match session.approve_profile_script(&id, source, origin) {
                    Ok(approval) => {
                        self.downloaded = None;
                        self.approval = Some(approval.clone());
                        revision.present(weak, move |data, language| {
                            show_approval(data, &approval);
                            data.set_status(
                                language
                                    .text("已批准此脚本版本。", "This script version is approved.")
                                    .into(),
                            );
                        });
                    }
                    Err(_) => revision.fail(weak, Notice::Approve),
                }
            }
            Action::Preview {
                yaml,
                mode,
                script,
                version,
                approval,
            } => {
                let fields = if yaml.trim().is_empty() {
                    Ok(Fields::default())
                } else {
                    yaml_serde::from_str(&yaml)
                };
                let fields = match fields {
                    Ok(fields) => fields,
                    Err(error) => {
                        revision.fail(
                            weak,
                            Notice::Draft(error.location().map(|location| location.line())),
                        );
                        return false;
                    }
                };
                let script = if mode == ExtensionMode::Standard {
                    None
                } else {
                    let Some(approved) = self.approval.as_ref().filter(|approved| {
                        approved.script_id.to_string() == version
                            && approved.content_sha256 == approval
                            && session
                                .store
                                .read_approved_script(approved)
                                .is_ok_and(|saved| saved == script)
                    }) else {
                        revision.fail(weak, Notice::ScriptChanged);
                        return false;
                    };
                    Some(approved.clone())
                };
                let draft = ProfileExtension {
                    mode,
                    standard: fields.standard,
                    custom: fields.custom,
                    script,
                };
                match session.begin_profile_extension_preview(&id, draft) {
                    Ok(pending) => {
                        let updates = updates.clone();
                        self.job = Some(tokio::spawn(async move {
                            let completed =
                                Completion::Preview(pending.prepare().await.map(Box::new));
                            let _ = updates
                                .send(Update::ProfileExtensionFinished(Outcome {
                                    revision,
                                    completed,
                                }))
                                .await;
                        }));
                    }
                    Err(_) => revision.fail(weak, Notice::Preview),
                }
            }
            Action::Apply(ticket) => {
                let Some(prepared) = ready.filter(|prepared| prepared.matches_ticket(&ticket))
                else {
                    revision.fail(weak, Notice::Expired);
                    return false;
                };
                let active = session.settings.active_profile.as_deref() == Some(id.as_str());
                match session.commit_profile_extension(prepared.ticket(), prepared) {
                    Ok(()) => {
                        revision.present(weak, |data, language| {
                            data.set_status(
                                language
                                    .text("订阅扩展已应用。", "Profile extension applied.")
                                    .into(),
                            );
                        });
                        return active;
                    }
                    Err(error) => revision.fail(
                        weak,
                        if error.is::<PreviewExpired>() {
                            Notice::Expired
                        } else {
                            Notice::Apply
                        },
                    ),
                }
            }
        }
        false
    }

    fn open(
        &mut self,
        session: &Session,
        id: &str,
        revision: &Revision,
        weak: &slint::Weak<AndroidWindow>,
    ) {
        self.approval = None;
        self.downloaded = None;
        let loaded = session.profile_extension(id).and_then(|draft| {
            let yaml = yaml_serde::to_string(&Fields {
                standard: draft.standard,
                custom: draft.custom,
            })?;
            let approved = draft
                .script
                .map(|approval| {
                    session
                        .store
                        .read_approved_script(&approval)
                        .map(|script| (approval, script))
                })
                .transpose()
                .context("读取已批准脚本失败");
            Ok((draft.mode, yaml, approved))
        });
        let Ok((mode, yaml, approved)) = loaded else {
            revision.fail(weak, Notice::Open);
            return;
        };
        if let Ok(Some((approval, _))) = &approved {
            self.approval = Some(approval.clone());
        }
        let sources: Vec<_> = session
            .profiles
            .iter()
            .filter(|profile| !profile.is_default() && profile.id != id)
            .map(|profile| (profile.id.clone(), profile.name.clone()))
            .collect();
        revision.present(weak, move |data, language| {
            data.set_yaml(yaml.into());
            data.set_mode(mode_value(mode).into());
            data.set_sources(ModelRc::new(VecModel::from(
                sources
                    .into_iter()
                    .map(|(id, label)| SelectOption {
                        id: id.into(),
                        label: label.into(),
                    })
                    .collect::<Vec<_>>(),
            )));
            match approved {
                Ok(Some((approval, script))) => {
                    data.set_script(script.into());
                    show_approval(data, &approval);
                }
                Err(_) => {
                    data.set_error(true);
                    data.set_status(Notice::ScriptChanged.render(language).into());
                }
                Ok(None) => {}
            }
            data.set_loaded(true);
        });
    }

    pub(super) fn finish(&mut self, outcome: Outcome, weak: &slint::Weak<AndroidWindow>) {
        let Outcome {
            revision,
            completed,
        } = outcome;
        if !revision.valid() {
            return;
        }
        self.job = None;
        match completed {
            Completion::Download(Ok(downloaded)) => {
                let text = downloaded.source.clone();
                self.downloaded = Some(downloaded);
                self.approval = None;
                revision.present(weak, move |data, language| {
                    data.set_script(text.into());
                    clear_approval(data);
                    data.set_status(
                        language
                            .text(
                                "请核对下载的脚本，再批准此版本。",
                                "Review the downloaded script before approving this version.",
                            )
                            .into(),
                    );
                });
            }
            Completion::Download(Err(_)) => revision.fail(weak, Notice::Download),
            Completion::Preview(Ok(mut prepared)) => {
                let ticket = prepared.ticket().to_string();
                let diff = std::mem::take(&mut prepared.diff);
                self.prepared = Some(*prepared);
                revision.present(weak, move |data, language| {
                    data.set_summary(summarize(diff, language).into());
                    data.set_ticket(ticket.into());
                });
            }
            Completion::Preview(Err(error)) => revision.fail(
                weak,
                if error.is::<PreviewExpired>() {
                    Notice::Expired
                } else {
                    Notice::Preview
                },
            ),
        }
    }
}

fn show_approval(data: &AndroidProfileExtensions<'_>, approval: &ScriptApproval) {
    data.set_script_id(approval.script_id.to_string().into());
    data.set_script_digest(approval.content_sha256.as_str().into());
}

fn mode_value(mode: ExtensionMode) -> &'static str {
    match mode {
        ExtensionMode::Standard => "standard",
        ExtensionMode::Script => "script",
        ExtensionMode::Combined => "combined",
    }
}

fn parse_mode(mode: &str) -> ExtensionMode {
    match mode {
        "script" => ExtensionMode::Script,
        "combined" => ExtensionMode::Combined,
        _ => ExtensionMode::Standard,
    }
}

fn summarize(diff: ExtensionDiff, language: Language) -> String {
    let labels = [
        language.text("新增", "Added"),
        language.text("删除", "Removed"),
        language.text("修改", "Changed"),
    ];
    [diff.added, diff.removed, diff.changed]
        .into_iter()
        .zip(labels)
        .map(|(items, label)| {
            let count = items.len();
            let paths = items.into_iter().take(8).collect::<Vec<_>>().join(", ");
            if paths.is_empty() {
                format!("{label} {count}")
            } else {
                format!("{label} {count}  {paths}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
