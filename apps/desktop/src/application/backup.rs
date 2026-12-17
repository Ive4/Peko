use super::*;
use peko::{
    control::{Command, desktop_backup_request},
    engine::{
        RestorePreview,
        backup_remote::{BackupAuth, BackupDestination, BackupReceipt},
    },
};
use peko_desktop_protocol::{
    BackupRemoteAction, BackupRemoteRequest, BackupRemoteTarget, BackupSnippetService,
};

#[derive(Debug, Clone)]
pub(super) enum Reply {
    Exported(Result<(), String>),
    RemoteUploaded(Result<BackupReceipt, String>),
    Previewed(RestoreScope, Result<RestorePreview, String>),
}

#[derive(Debug)]
pub(super) struct RemoteReceipt {
    pub service: &'static str,
    pub object_id: String,
}

pub(super) fn remote_command(
    request: BackupRemoteRequest,
    scope: RestoreScope,
    language: Language,
) -> Result<Command, String> {
    let (destination, object_id, auth) = match request.target {
        BackupRemoteTarget::WebDav {
            file,
            username,
            password,
        } => {
            let file = reqwest::Url::parse(file.trim()).map_err(|_| {
                language.text(
                    "请输入备份文件的 HTTPS 地址",
                    "Enter the HTTPS address of the backup file",
                )
            })?;
            (
                BackupDestination::WebDav { file },
                String::new(),
                BackupAuth::WebDav {
                    username,
                    password: password.into(),
                },
            )
        }
        BackupRemoteTarget::Snippet {
            service,
            object_id,
            token,
            passphrase,
        } => (
            match service {
                BackupSnippetService::Github => BackupDestination::GithubGist,
                BackupSnippetService::Gitee => BackupDestination::GiteeSnippet,
            },
            object_id.trim().to_owned(),
            BackupAuth::Snippet {
                token: token.into(),
                passphrase: passphrase.into(),
            },
        ),
    };
    Ok(match request.action {
        BackupRemoteAction::Upload => Command::BackupRemoteUpload { destination, auth },
        BackupRemoteAction::Preview => Command::BackupRemotePreview {
            receipt: BackupReceipt {
                destination,
                object_id,
            },
            scope,
            auth,
        },
    })
}

impl App {
    pub(super) fn backup_available(&self) -> bool {
        self.engine.is_some()
            && !self.working
            && !self.exiting
            && !self.picking_file
            && !self.backup_busy
            && self.settings.claude_protection.is_none()
            && self.claude.protection_pending.is_none()
    }

    pub(super) fn request_backup_file(
        &mut self,
        path: std::path::PathBuf,
        saving: bool,
    ) -> Task<Message> {
        let operation = if saving {
            Command::BackupCreate { path }
        } else {
            Command::BackupPreview {
                path,
                scope: self.backup_scope,
            }
        };
        self.request_backup(operation)
    }

    pub(super) fn request_remote_backup(&mut self, request: BackupRemoteRequest) -> Task<Message> {
        if !self.visible
            || self.page != Page::Settings
            || !self.backup_available()
            || self.confirmation.is_some()
        {
            return Task::none();
        }
        let webdav_url_to_persist = match &request.target {
            BackupRemoteTarget::WebDav { file, .. } => {
                let trimmed = file.trim();
                (!trimmed.is_empty() && trimmed != self.settings.webdav_backup_url)
                    .then(|| trimmed.to_owned())
            }
            BackupRemoteTarget::Snippet { .. } => None,
        };
        match remote_command(request, self.backup_scope, self.presentation_language) {
            Ok(operation) => {
                let backup_task = self.request_backup(operation);
                if let Some(url) = webdav_url_to_persist {
                    self.backup_webdav_url_input = url.clone();
                    let save_task = self.dispatch(Action::BackupWebDavUrl(url));
                    Task::batch([save_task, backup_task])
                } else {
                    backup_task
                }
            }
            Err(error) => {
                self.show_notice(error, true);
                Task::none()
            }
        }
    }

    fn request_backup(&mut self, operation: Command) -> Task<Message> {
        if !self.backup_available() {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let preview_scope = match &operation {
            Command::BackupPreview { scope, .. } | Command::BackupRemotePreview { scope, .. } => {
                Some(*scope)
            }
            _ => None,
        };
        let uploading = matches!(operation, Command::BackupRemoteUpload { .. });
        self.backup_busy = true;
        self.backup_action = match &operation {
            Command::BackupCreate { .. } => "export",
            Command::BackupPreview { .. } => "preview",
            Command::BackupRemoteUpload { .. } => "upload",
            Command::BackupRemotePreview { .. } => "remote-preview",
            _ => "",
        };
        Task::perform(
            async move {
                let response = desktop_backup_request(&engine, operation)
                    .await
                    .map_err(|error| format!("{error:#}"));
                if let Some(scope) = preview_scope {
                    Reply::Previewed(scope, response.and_then(decode))
                } else if uploading {
                    Reply::RemoteUploaded(response.and_then(decode))
                } else {
                    Reply::Exported(response.map(|_| ()))
                }
            },
            Message::BackupDone,
        )
    }

    pub(super) fn finish_backup(&mut self, reply: Reply) {
        self.backup_busy = false;
        self.backup_action = "";
        if self.exiting {
            return;
        }
        let language = self.presentation_language;
        match reply {
            Reply::Exported(Ok(())) => {
                self.show_notice(language.text("备份已导出", "Backup exported").into(), false);
            }
            Reply::RemoteUploaded(Ok(receipt)) => {
                self.backup_receipt = Some(RemoteReceipt {
                    service: match receipt.destination {
                        BackupDestination::WebDav { .. } => "webdav",
                        BackupDestination::GithubGist => "github",
                        BackupDestination::GiteeSnippet => "gitee",
                    },
                    object_id: receipt.object_id,
                });
                self.show_notice(
                    language
                        .text("远端备份已上传", "Remote backup uploaded")
                        .into(),
                    false,
                );
            }
            Reply::Previewed(scope, Ok(preview))
                if self.page == Page::Settings
                    && self.confirmation.is_none()
                    && self.settings.claude_protection.is_none()
                    && self.claude.protection_pending.is_none() =>
            {
                let _ = self.ask(
                    language.text("预览恢复", "Preview restore"),
                    preview.describe(scope, language),
                    language.text("确认恢复", "Restore"),
                    desktop_view::Pending::RestoreBackup(preview.ticket, preview.base_revision),
                );
            }
            Reply::Exported(Err(error))
            | Reply::RemoteUploaded(Err(error))
            | Reply::Previewed(_, Err(error)) => {
                self.show_notice(error, true);
            }
            Reply::Previewed(_, Ok(_)) => {}
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|error| error.to_string())
}
