use super::{Adapter, Applications, Receipt, Session};
use crate::{
    control::CaptureCapability,
    platform::windows_service::{
        self, application_capture as windows_capture, capture_launch::CaptureLaunch,
    },
};
use anyhow::{Context, Result, ensure};
use futures_util::future::BoxFuture;
use peko_client_core::application_scope::ScopeMode;
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

pub(in crate::engine) struct Windows {
    helper: PathBuf,
}

impl Windows {
    pub(in crate::engine) fn new(resources: &Path) -> Self {
        Self {
            helper: resources.with_file_name("peko-tun-launcher.exe"),
        }
    }
}

impl Adapter for Windows {
    fn capability(&self) -> CaptureCapability {
        if windows_capture::QUALIFIED {
            return CaptureCapability {
                modes: vec![ScopeMode::All, ScopeMode::Only, ScopeMode::Exclude],
                reason: None,
            };
        }
        CaptureCapability {
            modes: Vec::new(),
            reason: Some(windows_capture::QUALIFICATION.into()),
        }
    }

    fn applications<'a>(
        &'a self,
        ids: &'a BTreeSet<String>,
    ) -> BoxFuture<'a, Result<Applications>> {
        Box::pin(async {
            let ids = ids.clone();
            tokio::task::spawn_blocking(move || {
                let mut applications = Applications::default();
                for id in ids {
                    let path = Path::new(&id);
                    windows_capture::wfp::verify_local_drive(path)?;
                    match fs::metadata(path) {
                        Ok(metadata) if metadata.is_file() => {
                            windows_capture::verify_application(path)?;
                            applications.verified.insert(id);
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            applications.confirmed_absent.insert(id);
                        }
                        _ => anyhow::bail!("Windows capture application identity unavailable"),
                    }
                }
                Ok(applications)
            })
            .await?
        })
    }

    fn prepare(
        &self,
        receipt: Receipt,
        _interactive: bool,
    ) -> BoxFuture<'_, Result<Box<dyn Session>>> {
        Box::pin(async move {
            ensure!(
                windows_capture::QUALIFIED,
                "{}",
                windows_capture::QUALIFICATION
            );
            let helper = self.helper.clone();
            // The signed installer owns driver and helper replacement.
            // Capture preparation may start the existing fixed service
            // without interrupting an earlier owner to repair a bundle.
            tokio::task::spawn_blocking(move || windows_service::ensure_available(&helper, false))
                .await?
                .context("Windows application capture authorization failed")?;
            let launch = CaptureLaunch::new(receipt.generation, receipt.scope.clone());
            let session: Box<dyn Session> = Box::new(WindowsSession { receipt, launch });
            Ok(session)
        })
    }
}

struct WindowsSession {
    receipt: Receipt,
    launch: CaptureLaunch,
}

impl Session for WindowsSession {
    fn activate(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.launch.activate())
    }

    fn deactivate(&mut self) -> Result<()> {
        self.launch.release();
        Ok(())
    }

    fn finish_deactivation(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(self.launch.closed())
    }

    fn receipt(&self) -> Option<Receipt> {
        self.launch.active().then(|| self.receipt.clone())
    }

    fn windows_launch(&self) -> Option<CaptureLaunch> {
        Some(self.launch.clone())
    }
}

impl Drop for WindowsSession {
    fn drop(&mut self) {
        self.launch.release();
    }
}
