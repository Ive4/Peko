use super::*;
use peko_client_core::api::{HistoryPage, HistoryQuery};
use uuid::Uuid;

pub(super) struct Session {
    pub(super) enabled: bool,
    pub(super) uncertain: bool,
    generation: Mutex<Uuid>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            enabled: false,
            uncertain: false,
            generation: Mutex::new(Uuid::new_v4()),
        }
    }
}

impl Session {
    pub(super) fn for_remote(enabled: bool, uncertain: bool) -> Self {
        Self {
            enabled,
            uncertain,
            ..Self::default()
        }
    }
}

impl Engine {
    pub fn request_diagnostics_enabled(&self) -> bool {
        self.running() && self.request_diagnostics.enabled && !self.request_diagnostics.uncertain
    }

    pub fn request_diagnostics_unconfirmed(&self) -> bool {
        self.running() && self.request_diagnostics.uncertain
    }

    pub(super) fn advance_request_diagnostics_generation(&self) {
        *self
            .request_diagnostics
            .generation
            .lock()
            .expect("diagnostics generation lock") = Uuid::new_v4();
    }

    pub(super) fn reset_request_diagnostics(&mut self) {
        self.request_diagnostics = Session::default();
        self.invalidate_views();
    }

    pub(crate) fn request_diagnostics_generation(
        &mut self,
        require_confirmed_recording: bool,
    ) -> Result<(Uuid, u64)> {
        self.settings.require_mutable()?;
        ensure!(
            self.child
                .as_mut()
                .is_some_and(|child| matches!(child.try_wait(), Ok(None))),
            "请先启动内核"
        );
        ensure!(
            !require_confirmed_recording || !self.request_diagnostics.uncertain,
            "请求诊断状态未知，请重新设置"
        );
        let id = *self
            .request_diagnostics
            .generation
            .lock()
            .expect("diagnostics generation lock");
        Ok((id, self.view_revision()))
    }

    pub(super) async fn suspend_request_diagnostics(&mut self) -> Result<bool> {
        let restore = self.request_diagnostics_enabled();
        if restore || self.request_diagnostics.uncertain {
            self.set_request_diagnostics(false).await?;
        }
        Ok(restore)
    }

    pub async fn set_request_diagnostics_for_view(
        &mut self,
        enabled: bool,
        revision: u64,
    ) -> Result<()> {
        if let Some(remote) = self.remote.clone() {
            let result = remote
                .request::<Value>(ControlCommand::RequestDiagnosticsSetForView {
                    enabled,
                    revision,
                })
                .await;
            // Errors can still leave the owner with a newly confirmed state.
            let refresh = remote
                .request(ControlCommand::Meta)
                .await
                .and_then(|meta| self.apply_meta(meta));
            return result.map(|_| ()).and(refresh);
        }
        ensure!(
            self.view_revision() == revision,
            "请求诊断状态已变更，请重新设置"
        );
        self.set_request_diagnostics(enabled).await
    }

    pub async fn set_request_diagnostics(&mut self, enabled: bool) -> Result<()> {
        if self
            .remote_mutate(ControlCommand::RequestDiagnosticsSet { enabled })
            .await?
        {
            return Ok(());
        }
        self.settings.require_mutable()?;
        if !self.request_diagnostics.uncertain && self.request_diagnostics.enabled == enabled {
            return Ok(());
        }
        ensure!(
            self.child
                .as_mut()
                .is_some_and(|child| matches!(child.try_wait(), Ok(None))),
            "请先启动内核"
        );
        let response = match self.api.set_request_diagnostics(enabled).await {
            Ok(actual) if actual == enabled => Ok(()),
            Ok(_) => Err(anyhow::anyhow!("Meow 返回的请求诊断开关状态不一致")),
            Err(error)
                if peko_client_core::api::response_status(&error).is_some_and(|status| {
                    (400..500).contains(&status) && !matches!(status, 404 | 405)
                }) =>
            {
                return Err(error);
            }
            Err(error) => Err(error),
        };
        let (confirmed, failure) = if let Err(error) = response {
            // A lost acknowledgement can follow a successful patch. Read the
            // committed state without replaying the mutation or reloading routes.
            match self
                .api
                .connection_history(HistoryQuery {
                    before: None,
                    limit: 1,
                })
                .await
            {
                Ok(Some(HistoryPage {
                    enabled: Some(actual),
                    ..
                })) => {
                    let failure =
                        (actual != enabled).then(|| error.context("内核未应用请求诊断开关"));
                    (actual, failure)
                }
                Ok(_) => return Err(error.context("当前内核不支持请求诊断开关")),
                Err(readback) => {
                    self.request_diagnostics.uncertain = true;
                    return Err(error.context(format!("请求诊断状态无法读回：{readback:#}")));
                }
            }
        } else {
            (enabled, None)
        };
        self.request_diagnostics.enabled = confirmed;
        self.request_diagnostics.uncertain = false;
        self.advance_request_diagnostics_generation();
        self.invalidate_views();
        failure.map_or(Ok(()), Err)
    }
}
