use super::*;
use crate::{config::Language, messages};
use std::process::ExitStatus;

const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
];
const STABLE_UPTIME: Duration = Duration::from_secs(60);

enum Phase {
    Waiting(Instant),
    Restarted(Instant),
    Failed(String),
}

pub(super) struct Recovery {
    initial_exit: Option<ExitStatus>,
    profile: Option<String>,
    proxy: ProxySelection,
    attempts: usize,
    phase: Phase,
}

impl Recovery {
    fn new(status: ExitStatus, settings: &Settings, now: Instant) -> Self {
        Self {
            initial_exit: Some(status),
            profile: settings.active_profile.clone(),
            proxy: settings.proxy_selection(),
            attempts: 0,
            phase: Phase::Waiting(now + RETRY_DELAYS[0]),
        }
    }

    fn unresponsive(settings: &Settings, now: Instant) -> Self {
        Self {
            initial_exit: None,
            profile: settings.active_profile.clone(),
            proxy: settings.proxy_selection(),
            attempts: 0,
            phase: Phase::Restarted(now + STABLE_UPTIME),
        }
    }

    fn matches(&self, settings: &Settings) -> bool {
        self.profile == settings.active_profile && self.proxy == settings.proxy_selection()
    }

    fn failed_attempt(&mut self, now: Instant, language: Language, error: &str) {
        self.phase = match RETRY_DELAYS.get(self.attempts) {
            Some(&delay) => Phase::Waiting(now + delay),
            None => self.failure(language, error),
        };
    }

    fn failure(&self, language: Language, error: &str) -> Phase {
        Phase::Failed(match self.initial_exit {
            Some(status) => messages::core_recovery_failed(language, self.attempts, error, status),
            None => messages::core_recovery_unresponsive_failed(language, self.attempts, error),
        })
    }

    pub(super) fn status(&self) -> Option<CoreRecoveryStatus> {
        match &self.phase {
            Phase::Waiting(_) => Some(CoreRecoveryStatus::Retrying),
            Phase::Restarted(_) => None,
            Phase::Failed(error) => Some(CoreRecoveryStatus::Failed(error.clone())),
        }
    }
}

impl Engine {
    pub(super) async fn reap_exited_core(&mut self) -> Result<()> {
        let Some(child) = &mut self.child else {
            return Ok(());
        };
        let Some(status) = child.try_wait()? else {
            return Ok(());
        };
        let was_ready = !self.version.is_empty();
        self.child = None;
        self.reap_application_capture();
        self.set_runtime_receipt(None);
        self.reset_request_diagnostics();
        self.private_rule_sets = None;
        self.protection_guard = None;
        self.external_logs_until = None;
        self.set_logs(false);
        self.last_totals = None;
        self.version.clear();
        self.node_root.lock().expect("header route lock").take();
        // Keep the last stderr lines, including the error that caused the exit.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        for mut reader in self.readers.drain(..) {
            if tokio::time::timeout_at(deadline, &mut reader)
                .await
                .is_err()
            {
                reader.abort();
            }
        }
        let language = self.settings.language.resolve_desktop();
        let exit = messages::core_recovery_exit(language, status);
        append(&self.logs, format!("[客户端] {exit}"));

        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            status.signal()
        };
        #[cfg(not(unix))]
        let signal: Option<i32> = None;
        let started_at = self.launched_at.take();
        let lines = self.log_snapshot().unwrap_or_default();
        let record_exit = |network_restore: &str, restore_cause: Option<Value>| {
            let record = diagnostics::record_exit(json!({
                "kind": "unexpected",
                "started_at": started_at,
                "code": status.code(),
                "signal": signal,
                "network_restore": network_restore,
                "restore_cause": restore_cause,
                "recent_errors": diagnostics::error_tail(lines.iter().map(String::as_str)),
                "recent_log_events": diagnostics::log_events(lines.iter().map(String::as_str)),
            }));
            if atomic_write(
                &self.store.root.join("core-exit.json"),
                record.to_string().as_bytes(),
            )
            .is_err()
            {
                append(&self.logs, "[客户端] 无法保存内核退出记录");
            }
        };

        if self.control_server.is_none() || !was_ready {
            let restore = self.restore_crashed_network().await;
            record_exit(
                if restore.is_ok() {
                    "restored"
                } else {
                    "failed"
                },
                restore.as_ref().err().map(diagnostics::cause),
            );
            return restore.context("内核意外退出，恢复网络设置失败");
        }
        record_exit("deferred_for_recovery", None);

        let now = Instant::now();
        let recovery = match self.core_recovery.take() {
            Some(recovery) if matches!(recovery.phase, Phase::Failed(_)) => recovery,
            Some(mut recovery)
                if recovery.matches(&self.settings)
                    && matches!(recovery.phase, Phase::Restarted(stable_at) if now < stable_at) =>
            {
                let failure = messages::core_recovery_replacement_exit(language, status);
                recovery.failed_attempt(now, language, &failure);
                recovery
            }
            _ => Recovery::new(status, &self.settings, now),
        };
        self.update_core_recovery(recovery).await;
        Ok(())
    }

    pub(crate) async fn maintain_core(&mut self) -> Result<()> {
        self.reap_exited_core().await?;
        let Some(recovery) = &self.core_recovery else {
            return Ok(());
        };
        let Phase::Waiting(retry_at) = recovery.phase else {
            return Ok(());
        };
        if !recovery.matches(&self.settings) {
            self.core_recovery = None;
            return self.restore_crashed_network().await;
        }
        if self.running() || Instant::now() < retry_at {
            return Ok(());
        }

        let mut recovery = self.core_recovery.take().unwrap();
        recovery.attempts += 1;
        let language = self.settings.language.resolve_desktop();
        let attempt = messages::core_recovery_attempt(language, recovery.attempts);
        append(&self.logs, format!("[客户端] {attempt}"));
        match self.restart_after_exit().await {
            Ok(()) => {
                recovery.phase = Phase::Restarted(Instant::now() + STABLE_UPTIME);
                let succeeded = messages::core_recovery_succeeded(language);
                append(&self.logs, format!("[客户端] {succeeded}"));
            }
            Err(error) => {
                let failure = format!("{error:#}").replace(&self.settings.secret, "[密钥]");
                self.record_failure(&messages::core_recovery_attempt_failed(
                    language,
                    recovery.attempts,
                    &failure,
                ));
                if self.running() {
                    // A replacement that could not be stopped still owns the slot.
                    recovery.phase = recovery.failure(language, &failure);
                } else {
                    recovery.failed_attempt(Instant::now(), language, &failure);
                }
            }
        }
        self.update_core_recovery(recovery).await;
        Ok(())
    }

    pub(crate) fn controller_probe(&self) -> Option<(u32, Api)> {
        if self.is_remote() || self.version.is_empty() || self.core_recovery.is_some() {
            return None;
        }
        self.network_core().map(|pid| (pid, self.api.clone()))
    }

    pub(crate) async fn recover_unresponsive_core(&mut self) -> Result<()> {
        if self.controller_probe().is_none() {
            return Ok(());
        }
        let language = self.settings.language.resolve_desktop();
        append(
            &self.logs,
            format!(
                "[客户端] {}",
                messages::core_recovery_unresponsive(language)
            ),
        );
        self.stop_process().await?;
        let mut recovery = Recovery::unresponsive(&self.settings, Instant::now());
        recovery.attempts = 1;
        match self.restart_after_exit().await {
            Ok(()) => {
                recovery.phase = Phase::Restarted(Instant::now() + STABLE_UPTIME);
                append(
                    &self.logs,
                    format!("[客户端] {}", messages::core_recovery_succeeded(language)),
                );
            }
            Err(error) => {
                let failure = format!("{error:#}").replace(&self.settings.secret, "[密钥]");
                self.record_failure(&messages::core_recovery_attempt_failed(
                    language,
                    recovery.attempts,
                    &failure,
                ));
                if self.running() {
                    recovery.phase = recovery.failure(language, &failure);
                } else {
                    recovery.failed_attempt(Instant::now(), language, &failure);
                }
            }
        }
        self.update_core_recovery(recovery).await;
        Ok(())
    }

    async fn restart_after_exit(&mut self) -> Result<()> {
        let mut trace = startup::Trace::new(&self.settings, true);
        let result = async {
            trace.stage("wait_for_crashed_core");
            #[cfg(windows)]
            if self.windows_tun {
                self.wait_for_windows_core_ports().await?;
            }
            #[cfg(target_os = "macos")]
            if let Some(session) = &self.mac_tun
                && session.is_available()
            {
                session.wait_idle()?;
            }
            self.start_saved_network(&mut trace, false).await?;
            let child = self.child.as_mut().context("自动恢复未取得内核进程")?;
            if let Some(status) = child.try_wait()? {
                bail!("替换内核在恢复后退出：{status}");
            }
            Ok(())
        }
        .await;
        let result = match result {
            Err(error) if self.running() => {
                let stopped = self.stop_process().await;
                trace.cleanup(&stopped);
                Err(match stopped {
                    Ok(()) => error,
                    Err(stop) => error.context(format!("自动恢复后清理内核失败：{stop:#}")),
                })
            }
            result => result,
        };
        self.finish_startup(trace, &result).await;
        result
    }

    async fn update_core_recovery(&mut self, mut recovery: Recovery) {
        if let Phase::Failed(failure) = &mut recovery.phase {
            if let Err(error) = self.restore_crashed_network().await {
                let error = format!("{error:#}").replace(&self.settings.secret, "[密钥]");
                let language = self.settings.language.resolve_desktop();
                failure.push('\n');
                failure.push_str(&messages::core_recovery_cleanup_failed(language, error));
            }
            self.record_failure(failure);
        }
        self.core_recovery = Some(recovery);
    }

    async fn restore_crashed_network(&self) -> Result<()> {
        let proxy = if self.capture_cleanup_pending() {
            Ok(())
        } else {
            self.clear_system_proxy()
        };
        #[cfg(target_os = "macos")]
        self.mac_protection_dns(false).await?;
        proxy
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::process::ExitStatusExt;
    #[cfg(windows)]
    use std::os::windows::process::ExitStatusExt;

    fn fixture_exit() -> ExitStatus {
        ExitStatus::from_raw(7)
    }

    #[test]
    fn automatic_recovery_backs_off_and_reports_the_original_exit_at_the_limit() {
        let now = Instant::now();
        let original = fixture_exit();
        let mut recovery = Recovery::new(original, &Settings::default(), now);
        for (attempts, seconds) in [(0, 2), (1, 5), (2, 15)] {
            recovery.attempts = attempts;
            recovery.failed_attempt(now, Language::English, "fixture failure");
            assert!(
                matches!(recovery.phase, Phase::Waiting(at) if at == now + Duration::from_secs(seconds))
            );
            assert!(matches!(
                recovery.status(),
                Some(CoreRecoveryStatus::Retrying)
            ));
        }
        recovery.attempts = 3;
        recovery.failed_attempt(now, Language::English, "fixture last failure");
        let Some(CoreRecoveryStatus::Failed(error)) = recovery.status() else {
            panic!("attempts remained after the third failure");
        };
        assert!(error.contains(&original.to_string()));
        assert!(error.contains("fixture last failure"));
    }

    #[test]
    fn unresponsive_recovery_reports_unresponsive_message_at_the_limit() {
        let now = Instant::now();
        let mut recovery = Recovery::unresponsive(&Settings::default(), now);
        recovery.attempts = 3;
        recovery.failed_attempt(now, Language::English, "fixture unresponsive failure");
        let Some(CoreRecoveryStatus::Failed(error)) = recovery.status() else {
            panic!("unresponsive recovery must fail after exhausting retries");
        };
        assert!(error.contains("stopped responding"));
        assert!(error.contains("fixture unresponsive failure"));
    }

    #[tokio::test]
    async fn explicit_stop_clears_a_due_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let mut engine = test_support::fixture(Store::at(directory.path().to_path_buf()).unwrap());
        let now = Instant::now() - Duration::from_secs(3);
        engine.core_recovery = Some(Recovery::new(fixture_exit(), &engine.settings, now));
        engine.stop().await.unwrap();
        engine.maintain_core().await.unwrap();
        assert!(!engine.running());
        assert!(
            engine
                .poll(Scope::Other)
                .await
                .unwrap()
                .core_recovery
                .is_none()
        );
    }

    #[tokio::test]
    async fn a_different_active_profile_cancels_a_due_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let mut engine = test_support::fixture(Store::at(directory.path().to_path_buf()).unwrap());
        let now = Instant::now() - Duration::from_secs(3);
        engine.core_recovery = Some(Recovery::new(fixture_exit(), &engine.settings, now));
        engine.settings.active_profile = Some("replacement profile".into());
        engine.maintain_core().await.unwrap();
        assert!(!engine.running());
        assert!(
            engine
                .poll(Scope::Other)
                .await
                .unwrap()
                .core_recovery
                .is_none()
        );
    }
}
