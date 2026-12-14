use super::{EVENTS, State, profile_picker};
use anyhow::{Context, Result, ensure};
use peko_mobile_runtime::{
    backup::{PreparedBackupRestore, PreviewExpired},
    core::config::{
        Language,
        backup::{RestoreScope, read_zip, write_zip},
        documents::Recovery,
    },
};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const ARCHIVE_TOKEN_BYTES: usize = 24;

pub(super) struct Backup {
    directory: PathBuf,
    pending: Option<Transfer>,
    preview: Option<PreparedBackupRestore>,
}

impl Backup {
    pub(super) fn new(cache: &Path) -> Self {
        let directory = cache.join("portable-backups");
        if fs::symlink_metadata(&directory).is_ok_and(|metadata| metadata.is_dir())
            && let Ok(entries) = fs::read_dir(&directory)
        {
            // Only remove our own staging filenames left behind by a process exit.
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|part| part.to_str()) == Some("zip")
                    && path
                        .file_stem()
                        .and_then(|part| part.to_str())
                        .is_some_and(is_archive_token)
                {
                    let _ = fs::remove_file(path);
                }
            }
        }
        Self {
            directory,
            pending: None,
            preview: None,
        }
    }

    pub(super) fn busy(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn accepts(&self, value: &Value) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|transfer| value["request"].as_i64() == Some(i64::from(transfer.request)))
    }

    pub(super) fn view(&self, language: Language) -> View {
        let mut view = View {
            busy: self.busy(),
            ..Default::default()
        };
        if let Some(preview) = &self.preview {
            view.ticket = preview.ticket().to_string();
            view.portable = preview.summary.scope == RestoreScope::PortableSettingsAndProfiles;
            view.summary = crate::messages::backup_restore_counts(
                language,
                preview.summary.profiles_to_add,
                preview.summary.renamed.len(),
                preview.summary.profiles_to_update,
            );
            for name in preview.summary.renamed.iter().take(4) {
                view.summary.push('\n');
                view.summary.push_str(name);
            }
        }
        view
    }
}

#[derive(Default)]
pub(super) struct View {
    pub(super) busy: bool,
    pub(super) portable: bool,
    pub(super) ticket: String,
    pub(super) summary: String,
}

struct Transfer {
    request: i32,
    archive: NamedTempFile,
    scope: Option<RestoreScope>,
}

fn is_archive_token(value: &str) -> bool {
    value.len() == ARCHIVE_TOKEN_BYTES && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn create_archive(directory: &Path) -> Result<NamedTempFile> {
    fs::create_dir_all(directory)?;
    ensure!(
        fs::symlink_metadata(directory)?.is_dir(),
        "Invalid backup cache directory"
    );
    Ok(tempfile::Builder::new()
        .prefix("")
        .suffix(".zip")
        .rand_bytes(ARCHIVE_TOKEN_BYTES)
        .tempfile_in(directory)?)
}

fn check_allowed(state: &State, language: Language) -> Result<()> {
    ensure!(
        !state.saved_protection_recovery.is_active()
            && state.protection_change.is_none()
            && state.session.settings.claude_protection.is_none(),
        crate::messages::backup_protection_locked(language)
    );
    Ok(())
}

fn check_ipv6(state: &State, preview: &PreparedBackupRestore, language: Language) -> Result<()> {
    if preview.changes_ipv6() {
        let platform = state
            .session
            .native
            .request(json!({"op":"state"}))
            .context(crate::messages::vpn_disconnect_unconfirmed(language))?;
        ensure!(
            crate::settings_input::ipv6_change_available(&platform),
            crate::messages::ipv6_requires_vpn_disconnect(language)
        );
    }
    Ok(())
}

pub(super) async fn command(state: &mut State, action: &str, value: &str) -> Result<bool> {
    let language = state.presentation_language;
    let backup = &state.backup;
    if matches!(action, "cancel" | "apply") {
        let ticket_matches = backup
            .preview
            .as_ref()
            .is_some_and(|preview| preview.matches_ticket(value));
        ensure!(
            ticket_matches,
            crate::messages::backup_preview_expired(language)
        );
        if action == "cancel" {
            state.backup.preview = None;
            return Ok(false);
        }
        check_allowed(state, language)?;
        check_ipv6(
            state,
            backup.preview.as_ref().expect("matched preview"),
            language,
        )?;
        let preview = state.backup.preview.take().expect("matched preview");
        if let Err(error) = state.session.apply_backup_restore(preview) {
            if error.downcast_ref::<PreviewExpired>().is_some() {
                anyhow::bail!(crate::messages::backup_preview_expired(language));
            }
            if error
                .downcast_ref::<Recovery>()
                .is_some_and(|status| status.critical())
            {
                return Err(error.context(crate::messages::backup_recovery_failed(language)));
            }
            anyhow::bail!(crate::messages::backup_restore_failed(language));
        }
        state.presentation_language = super::live_language::resolve(
            state.session.settings.language,
            state.session.native.as_ref(),
        );
        state.notice = crate::messages::backup_restored(state.presentation_language).into();
        state.notice_error = false;
        state.notice_followup = true;
        return Ok(true);
    }

    check_allowed(state, language)?;
    ensure!(
        !backup.busy()
            && state.profile_picker.pending().is_none()
            && state.theme_picker.is_none()
            && state.rule_set_picker.is_none(),
        crate::messages::wait_for_file_selection(language)
    );
    let scope = match action {
        "export" => None,
        "profiles" => Some(RestoreScope::ProfilesOnly),
        "portable" => Some(RestoreScope::PortableSettingsAndProfiles),
        _ => return Ok(false),
    };
    let request =
        profile_picker::next_id().context(crate::messages::backup_document_failed(language))?;
    let archive = create_archive(&backup.directory)
        .map_err(|_| anyhow::anyhow!(crate::messages::backup_document_failed(language)))?;
    let archive = if scope.is_none() {
        let snapshot = state
            .session
            .portable_backup()
            .map_err(|_| anyhow::anyhow!(crate::messages::backup_document_failed(language)))?;
        tokio::task::spawn_blocking(move || -> Result<NamedTempFile> {
            write_zip(archive.as_file(), &snapshot)?;
            archive.as_file().sync_all()?;
            Ok(archive)
        })
        .await?
        .map_err(|_| anyhow::anyhow!(crate::messages::backup_document_failed(language)))?
    } else {
        archive
    };
    let archive_token = archive
        .path()
        .file_stem()
        .and_then(|part| part.to_str())
        .filter(|token| is_archive_token(token))
        .context(crate::messages::backup_document_failed(language))?;
    EVENTS.expect_file(request);
    if state
        .session
        .native
        .request(json!({
        "op":"pick-file", "request":request, "backup":archive_token, "save":scope.is_none(),
        }))
        .is_err()
    {
        EVENTS.finish_file(request);
        anyhow::bail!(crate::messages::backup_document_failed(language));
    }
    state.backup.preview = None;
    state.backup.pending = Some(Transfer {
        request,
        archive,
        scope,
    });
    Ok(false)
}

pub(super) async fn settle(state: &mut State, kind: &str) -> Result<()> {
    let transfer = state
        .backup
        .pending
        .take()
        .expect("matched backup document");
    EVENTS.finish_file(transfer.request);
    let language = state.presentation_language;
    if kind == "file-cancelled" {
        return Ok(());
    }
    ensure!(
        kind == "file",
        crate::messages::backup_document_failed(language)
    );
    if let Some(scope) = transfer.scope {
        check_allowed(state, language)?;
        let archive = transfer.archive;
        let snapshot = tokio::task::spawn_blocking(move || read_zip(archive.as_file()))
            .await?
            .map_err(|_| anyhow::anyhow!(crate::messages::backup_document_failed(language)))?;
        let preview = state
            .session
            .prepare_backup_restore(snapshot, scope)
            .map_err(|_| anyhow::anyhow!(crate::messages::backup_restore_failed(language)))?;
        check_ipv6(state, &preview, language)?;
        state.backup.preview = Some(preview);
    } else {
        state.notice = crate::messages::backup_exported(language).into();
        state.notice_error = false;
        state.notice_followup = true;
    }
    Ok(())
}
