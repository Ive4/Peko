// Native adapters remain unavailable until their platform qualification.
use super::{Engine, ProxyMode, Settings, Store};
use crate::control::{
    CaptureCapability, CaptureChange, CaptureSnapshot, CaptureState, CaptureStatus,
};
use crate::profile_transaction::Transaction;
use anyhow::{Context, Result, ensure};
use futures_util::future::BoxFuture;
use peko_client_core::application_scope::{Scope, ScopeMode};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, io};

const PREFERENCES: &str = "application-capture.json";

#[cfg(windows)]
#[path = "application_capture_windows.rs"]
mod windows;
#[cfg(windows)]
pub(super) use windows::Windows;

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Preference {
    scope: Scope,
    pub(super) selected: bool,
    revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Receipt {
    pub(super) scope: Scope,
    pub(super) generation: uuid::Uuid,
}

#[derive(Default)]
pub(super) struct Applications {
    pub(super) verified: BTreeSet<String>,
    pub(super) confirmed_absent: BTreeSet<String>,
}

// Preparation may authorize and reserve resources. It must not arm any entry.
// The generation is unique to the attempt and binds native replies to it.
pub(super) trait Adapter: Send + Sync {
    fn capability(&self) -> CaptureCapability;
    fn applications<'a>(&'a self, ids: &'a BTreeSet<String>)
    -> BoxFuture<'a, Result<Applications>>;
    fn prepare(
        &self,
        request: Receipt,
        interactive: bool,
    ) -> BoxFuture<'_, Result<Box<dyn Session>>>;
}

// Only the owner holds a session. It can be activated once. Drop releases
// partially installed resources, and the native adapter must also arrange
// cleanup when owner death prevents Drop.
pub(super) trait Session: Send + Sync {
    fn activate(&mut self) -> BoxFuture<'_, Result<()>>;
    fn deactivate(&mut self) -> Result<()>;
    fn receipt(&self) -> Option<Receipt>;
    fn finish_deactivation(&mut self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    #[cfg(windows)]
    fn windows_launch(
        &self,
    ) -> Option<crate::platform::windows_service::capture_launch::CaptureLaunch> {
        None
    }
}

pub(super) struct Owned {
    expected: Receipt,
    session: Box<dyn Session>,
    attempted: bool,
    closed: bool,
}

impl Owned {
    async fn activate(&mut self) -> Result<()> {
        ensure!(
            !self.attempted,
            "Application capture generation already used"
        );
        self.attempted = true;
        self.session.activate().await?;
        ensure!(
            self.confirmed(),
            "Application capture readiness receipt did not match"
        );
        Ok(())
    }

    pub(super) async fn deactivate(&mut self) -> Result<()> {
        if !self.attempted || self.closed {
            return Ok(());
        }
        self.session.deactivate()?;
        self.session.finish_deactivation().await?;
        ensure!(
            self.session.receipt().is_none(),
            "Application capture did not stop"
        );
        self.closed = true;
        Ok(())
    }

    fn confirmed(&self) -> bool {
        self.session.receipt().as_ref() == Some(&self.expected)
    }

    #[cfg(windows)]
    pub(super) fn windows_generation(&self) -> Option<uuid::Uuid> {
        self.session
            .windows_launch()
            .map(|launch| launch.generation())
    }
}

pub(super) struct Capture {
    saved: Preference,
    preference_failure: Option<&'static str>,
    revision: u64,
    pub(super) adapter: Option<Box<dyn Adapter>>,
    pub(super) active: Option<Owned>,
    pub(super) retiring: Option<Owned>,
    pub(super) remote: Option<CaptureState>,
}

impl Default for Capture {
    fn default() -> Self {
        Self {
            saved: Preference::default(),
            preference_failure: None,
            // Replacing an owner invalidates earlier controllers, including
            // sessions which have never written a preference. Keep JSON
            // revisions exactly representable by JavaScript numbers.
            revision: uuid::Uuid::new_v4().as_u128() as u64 & ((1 << 48) - 1),
            adapter: None,
            active: None,
            retiring: None,
            remote: None,
        }
    }
}

impl Capture {
    #[cfg(windows)]
    pub(super) fn managed_generation(&self) -> Option<uuid::Uuid> {
        let owner = self.active.as_ref()?;
        owner
            .confirmed()
            .then(|| owner.windows_generation())
            .flatten()
    }

    pub(super) fn load(store: &Store) -> Self {
        let mut capture = Self::default();
        match fs::read(store.root.join(PREFERENCES)) {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(saved) => capture.saved = saved,
                Err(_) => capture.preference_failure = Some("capture_preferences_invalid"),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => capture.preference_failure = Some("capture_preferences_unreadable"),
        }
        if capture.revision == capture.saved.revision {
            capture.revision += 1;
        }
        capture
    }

    pub(super) fn saved_selection(&self) -> bool {
        self.saved.selected
    }

    pub(super) fn selected(&self, legacy: ProxyMode) -> bool {
        // A legacy executable may have changed its mode while owning the directory.
        self.saved_selection() && legacy == ProxyMode::Off
    }

    fn next(&self, scope: Scope, selected: bool) -> Preference {
        Preference {
            scope,
            selected,
            revision: self.revision + 1,
        }
    }

    pub(super) fn deselect(&self) -> Option<Preference> {
        self.saved_selection()
            .then(|| self.next(self.saved.scope.clone(), false))
    }

    pub(super) fn accept(&mut self, preference: Preference) {
        self.revision = preference.revision;
        self.saved = preference;
    }

    pub(super) fn invalidate(&mut self) {
        self.revision += 1;
    }

    pub(super) fn release(&mut self) {
        if let Some(owner) = self.active.take() {
            #[cfg(windows)]
            if owner.session.windows_launch().is_some() {
                let mut owner = owner;
                let _ = owner.session.deactivate();
                self.retiring = Some(owner);
                self.invalidate();
                return;
            }
            drop(owner);
            self.invalidate();
        }
    }

    fn capability(&self) -> CaptureCapability {
        if let Some(reason) = self.preference_failure {
            return CaptureCapability {
                modes: Vec::new(),
                reason: Some(reason.into()),
            };
        }
        self.adapter.as_ref().map_or_else(
            || CaptureCapability {
                modes: Vec::new(),
                reason: Some("native_adapter_unavailable".into()),
            },
            |adapter| adapter.capability(),
        )
    }

    fn state(&self, running: bool, protected: bool, legacy: ProxyMode) -> CaptureState {
        let capability = self.capability();
        let selected = self.selected(legacy);
        let active = self
            .active
            .as_ref()
            .filter(|active| running && !protected && selected && active.confirmed());
        let status = if protected {
            CaptureStatus::Protected
        } else if active.is_some() {
            CaptureStatus::Applied
        } else if capability.modes.is_empty() {
            CaptureStatus::Unavailable
        } else {
            CaptureStatus::Stopped
        };
        CaptureState {
            snapshot: CaptureSnapshot {
                saved: self.saved.scope.clone(),
                applied: active.map(|active| active.expected.scope.clone()),
                revision: self.revision,
            },
            selected,
            applied_revision: active.map(|_| self.revision),
            status,
            capability,
        }
    }

    fn adapter(&self, mode: ScopeMode) -> Result<&dyn Adapter> {
        let capability = self.capability();
        ensure!(
            capability.modes.contains(&mode),
            "Application capture unavailable: {}",
            capability
                .reason
                .as_deref()
                .unwrap_or("scope_mode_unavailable")
        );
        self.adapter
            .as_deref()
            .context("Application capture adapter unavailable")
    }

    async fn resolve(&self, saved: &Scope) -> Result<Scope> {
        let adapter = self.adapter(saved.mode)?;
        let apps = if saved.mode == ScopeMode::All {
            Applications::default()
        } else {
            adapter.applications(&saved.app_ids).await?
        };
        saved.for_apply(&apps.verified, &apps.confirmed_absent)
    }

    async fn prepare(&self, scope: Scope, interactive: bool) -> Result<Owned> {
        let expected = Receipt {
            scope,
            generation: uuid::Uuid::new_v4(),
        };
        let session = self
            .adapter(expected.scope.mode)?
            .prepare(expected.clone(), interactive)
            .await?;
        ensure!(
            session.receipt().is_none(),
            "Application capture prepared an active session"
        );
        Ok(Owned {
            expected,
            session,
            attempted: false,
            closed: false,
        })
    }
}

impl Engine {
    pub(super) fn capture_cleanup_pending(&self) -> bool {
        self.capture.retiring.is_some() || rundown_pending()
    }

    pub(super) async fn retire_capture(&mut self, owner: Option<Owned>) -> Result<()> {
        let Some(mut owner) = owner.or_else(|| self.capture.retiring.take()) else {
            #[cfg(windows)]
            if self.capture.active.is_none()
                && let Some(generation) =
                    crate::platform::windows_service::pending_capture_rundown()?
            {
                crate::platform::windows_service::capture_launch::verify_rundown(generation)
                    .await
                    .context("Application capture cleanup remains unconfirmed")?;
                crate::proxy::Backend::set_system_mode(self, ProxyMode::Off).await?;
            }
            return Ok(());
        };
        if let Err(error) = owner.deactivate().await {
            self.set_runtime_receipt(None);
            self.capture.retiring = Some(owner);
            return Err(error.context("Application capture cleanup remains unconfirmed"));
        }
        Ok(())
    }

    pub fn application_capture_state(&self) -> Option<CaptureState> {
        if self.is_remote() {
            return self.capture.remote.clone();
        }
        Some(self.capture.state(
            self.running(),
            self.settings.claude_protection.is_some(),
            self.settings.proxy_mode,
        ))
    }

    pub async fn refresh_application_capture_state(&mut self) -> Result<Option<CaptureState>> {
        if let Some(remote) = self.remote.clone() {
            let meta = remote.request(crate::control::Command::Meta).await?;
            self.apply_meta(meta)?;
            return Ok(self.capture.remote.clone());
        }
        self.reap_application_capture();
        Ok(self.application_capture_state())
    }

    pub(crate) fn reap_application_capture(&mut self) {
        let Some(active) = &self.capture.active else {
            return;
        };
        let core_exited = self
            .child
            .as_mut()
            .is_some_and(|child| !matches!(child.try_wait(), Ok(None)));
        if core_exited || !self.running() || !active.confirmed() {
            self.capture.release();
        }
    }

    pub async fn apply_application_capture(
        &mut self,
        change: CaptureChange,
    ) -> Result<CaptureSnapshot> {
        if let Some(remote) = self.remote.clone() {
            let result = remote
                .request(crate::control::Command::ApplicationCapture { change })
                .await;
            if let Ok(meta) = remote.request(crate::control::Command::Meta).await {
                self.apply_meta(meta)?;
            } else {
                self.capture.remote = None;
            }
            return result;
        }
        let mut stage: &'static str = "precheck";
        let result = self
            .apply_application_capture_local(change, &mut stage)
            .await;
        if let Err(error) = &result {
            let raw = format!("{error:#}");
            let sanitized = peko_client_core::support::sanitize_single_line_detail(
                &raw,
                &[&self.settings.secret],
                true,
                600,
            );
            if !sanitized.is_empty() {
                super::append(
                    &self.logs,
                    format!("[客户端] 应用接管范围保存失败（{stage}）：{sanitized}"),
                );
            }
            peko_client_core::support::record_client_event(
                &self.store.root,
                "error",
                "apply_application_capture",
                stage,
                &raw,
                &[&self.settings.secret],
            );
        }
        result
    }

    async fn apply_application_capture_local(
        &mut self,
        change: CaptureChange,
        stage: &mut &'static str,
    ) -> Result<CaptureSnapshot> {
        *stage = "precheck";
        self.settings.require_mutable()?;
        self.reap_application_capture();
        self.retire_capture(None).await?;
        *stage = "conflict_check";
        ensure!(
            change.expected_revision == self.capture.revision,
            "Application capture changed; refresh the scope before applying it"
        );
        *stage = "resolve_scope";
        let scope = self.capture.resolve(&change.scope).await?;
        let saved = if scope.mode == ScopeMode::All {
            scope.clone()
        } else {
            change.scope
        };
        let next = self.capture.next(saved, true);
        *stage = "prepare_candidate";
        let mut candidate = if self.running() {
            Some(
                self.prepare_capture_candidate(scope, true, &self.settings)
                    .await?,
            )
        } else {
            None
        };
        let legacy = if self.running() {
            crate::proxy::current(self).await?
        } else {
            ProxyMode::Off
        };
        let settings = Settings {
            proxy_mode: ProxyMode::Off,
            ..self.settings.clone()
        };
        *stage = "stage_settings";
        let mut transaction = self.stage_network_settings(&settings, Some(&next))?;
        let mut previous = self.capture.active.take();
        *stage = "activate_and_commit";
        let result = async {
            if let Some(previous) = &mut previous {
                previous.deactivate().await?;
            }
            if let Some(candidate) = &mut candidate {
                self.activate_application_capture(candidate).await?;
            }
            transaction.commit_with_logs(&self.logs)
        }
        .await;
        if let Err(error) = result {
            let retired = self.retire_capture(candidate).await;
            let disk = transaction.rollback();
            let runtime = async {
                retired?;
                self.restore_capture_or_proxy(previous, legacy).await
            }
            .await;
            return Err(error.context(format!(
                "Application capture change failed (runtime recovery: {runtime:?}, preferences recovery: {disk:?})"
            )));
        }
        self.settings = settings;
        self.capture.accept(next);
        self.capture.active = candidate;
        Ok(self
            .capture
            .state(self.running(), false, ProxyMode::Off)
            .snapshot)
    }

    pub(super) fn stage_network_settings(
        &self,
        settings: &Settings,
        preference: Option<&Preference>,
    ) -> Result<Transaction> {
        settings.validate()?;
        let mut transaction = Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(settings)?,
        )?;
        if let Some(preference) = preference {
            transaction.stage(
                &self.store.root.join(PREFERENCES),
                &serde_json::to_vec_pretty(preference)?,
            )?;
        }
        transaction.prepare()?;
        Ok(transaction)
    }

    pub(super) async fn restore_capture_or_proxy(
        &mut self,
        previous: Option<Owned>,
        legacy: ProxyMode,
    ) -> Result<()> {
        self.restore_capture_or_proxy_selection(
            previous,
            crate::proxy::ProxySelection::from_legacy(legacy),
        )
        .await
    }

    pub(super) async fn restore_capture_or_proxy_selection(
        &mut self,
        previous: Option<Owned>,
        previous_selection: crate::proxy::ProxySelection,
    ) -> Result<()> {
        if let Some(previous) = previous {
            let recovered = self.restore_previous_application_capture(previous).await;
            if recovered.is_err() {
                self.capture.invalidate();
            }
            recovered?;
        } else if self.running() {
            self.retire_capture(None).await?;
            crate::proxy::restore_selection(self, previous_selection).await?;
        }
        Ok(())
    }

    pub(super) async fn restore_previous_application_capture(
        &mut self,
        previous: Owned,
    ) -> Result<()> {
        let scope = previous.expected.scope.clone();
        self.retire_capture(Some(previous)).await?;
        ensure!(
            self.capture.resolve(&scope).await? == scope,
            "Previously applied application identities changed during recovery"
        );
        let mut fresh = self
            .prepare_capture_candidate(scope, false, &self.settings)
            .await?;
        if let Err(error) = self.activate_application_capture(&mut fresh).await {
            self.retire_capture(Some(fresh)).await?;
            return Err(error);
        }
        self.capture.active = Some(fresh);
        Ok(())
    }

    pub(super) async fn prepare_saved_capture(&self, settings: &Settings) -> Result<Owned> {
        let scope = self.capture.resolve(&self.capture.saved.scope).await?;
        self.prepare_capture_candidate(scope, false, settings).await
    }

    async fn prepare_capture_candidate(
        &self,
        scope: Scope,
        interactive: bool,
        settings: &Settings,
    ) -> Result<Owned> {
        let owner = self.capture.prepare(scope, interactive).await?;
        #[cfg(not(windows))]
        let _ = settings;
        #[cfg(windows)]
        if let Some(launch) = owner.session.windows_launch() {
            let id = settings
                .active_profile
                .as_deref()
                .context("No active profile")?;
            let (_, raw) = self.rule_source(id)?;
            let payload = self.profile_payload_for_ingress(
                &raw,
                settings,
                id,
                super::RuleIngress::Capture(launch.generation()),
            )?;
            self.validate(&payload.ordinary).await?;
            self.validate_staged_application_rules(&payload, settings.global_override_enabled)
                .await?;
            launch
                .reserve(
                    &self.store.runtime(),
                    payload.selected(&settings.run_mode, false),
                )
                .await?;
        }
        Ok(owner)
    }

    pub(super) async fn activate_application_capture(
        &mut self,
        candidate: &mut Owned,
    ) -> Result<()> {
        self.proxy_mode(ProxyMode::Off).await?;
        let config: serde_json::Value = self.api.get("configs").await?;
        ensure!(
            config["tun"]["enable"].as_bool() == Some(false)
                && crate::proxy::Backend::system_mode(self)? == ProxyMode::Off,
            "Application capture requires an exclusive network entry"
        );
        #[cfg(windows)]
        if let Some(launch) = candidate.session.windows_launch() {
            return self.start_application_capture_core(candidate, launch).await;
        }
        candidate.activate().await
    }

    #[cfg(windows)]
    async fn start_application_capture_core(
        &mut self,
        candidate: &mut Owned,
        launch: crate::platform::windows_service::capture_launch::CaptureLaunch,
    ) -> Result<()> {
        let mut previous = self
            .restart_state()
            .await?
            .context("Application capture core is not running")?;
        previous.application_capture = false;
        let saved_host = self.windows_tun;
        self.stop_process().await?;
        self.windows_tun = true;
        self.windows_capture_launch = Some(launch);
        let result = async {
            self.resume_core(&previous).await?;
            candidate.activate().await
        }
        .await;
        self.windows_capture_launch = None;
        if let Err(error) = result {
            candidate.deactivate().await?;
            self.stop_process().await?;
            self.windows_tun = saved_host;
            self.resume_core(&previous).await?;
            return Err(error);
        }
        Ok(())
    }

    pub(super) async fn restore_application_capture(&mut self) -> Result<()> {
        self.reap_application_capture();
        self.retire_capture(None).await?;
        if self.capture.active.is_some()
            || !self.capture.selected(self.settings.proxy_mode)
            || !self.running()
        {
            return Ok(());
        }
        self.capture.invalidate();
        let mut candidate = self.prepare_saved_capture(&self.settings).await?;
        if let Err(error) = self.activate_application_capture(&mut candidate).await {
            self.retire_capture(Some(candidate)).await?;
            return Err(error);
        }
        self.capture.active = Some(candidate);
        Ok(())
    }
}

pub(super) fn rundown_pending() -> bool {
    #[cfg(windows)]
    {
        !matches!(
            crate::platform::windows_service::pending_capture_rundown(),
            Ok(None)
        )
    }
    #[cfg(not(windows))]
    false
}
