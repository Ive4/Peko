use super::{Event, capture, helper_command};
use anyhow::{Context, Result, ensure};
use peko_client_core::application_scope::Scope;
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::Path,
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::{interval, timeout},
};
use uuid::Uuid;

const LOST: u8 = u8::MAX;
static NEXT_ORDER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub(crate) struct CaptureLaunch {
    request: capture::Request,
    state: Arc<State>,
}

struct State {
    command: AtomicU8,
    receipt: Mutex<(u8, Instant)>,
    keeper: Mutex<Option<Keeper>>,
}

struct Keeper {
    _process: Child,
    config_digest: [u8; 32],
}

impl CaptureLaunch {
    pub(crate) fn generation(&self) -> Uuid {
        self.request.generation
    }

    pub(crate) fn new(generation: Uuid, scope: Scope) -> Self {
        Self {
            request: capture::Request {
                generation,
                scope,
                order: NEXT_ORDER.fetch_add(1, Ordering::Relaxed),
            },
            state: Arc::new(State {
                command: AtomicU8::new(capture::PREPARING),
                receipt: Mutex::new((capture::PREPARING, Instant::now())),
                keeper: Mutex::new(None),
            }),
        }
    }

    pub(crate) fn command(&self) -> Result<Command> {
        let mut command = helper_command("--windows-capture-bridge")?;
        command.stdin(Stdio::piped());
        Ok(command)
    }

    pub(crate) async fn reserve(&self, directory: &Path, yaml: &str) -> Result<()> {
        let directory_owned = directory.to_path_buf();
        let yaml_owned = yaml.to_owned();
        let generation_simple = self.generation().simple().to_string();
        let (config, config_digest) = tokio::task::spawn_blocking(move || -> Result<_> {
            let temp = directory_owned.join("temp");
            std::fs::create_dir_all(&temp)?;
            let mut config = tempfile::Builder::new()
                .prefix(&format!("capture-{generation_simple}-"))
                .suffix(".yaml")
                .tempfile_in(temp)?;
            config.write_all(yaml_owned.as_bytes())?;
            let config = config.into_temp_path();
            let config_digest: [u8; 32] = Sha256::digest(yaml_owned.as_bytes()).into();
            Ok((config, config_digest))
        })
        .await
        .context("Windows capture configuration staging aborted")??;
        let mut wire = serde_json::to_vec(&capture::Reserve {
            capture: self.request.clone(),
            directory: directory.into(),
            config: config.to_path_buf(),
            config_digest,
        })?;
        wire.push(b'\n');
        ensure!(
            wire.len() <= 64 * 1024,
            "Windows capture request exceeds the pipe limit"
        );
        let mut process = helper_command("--windows-capture-reserve")?
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        timeout(Duration::from_secs(12), async {
            let mut input = process
                .stdin
                .take()
                .context("Windows capture reservation input unavailable")?;
            input.write_all(&wire).await?;
            process.stdin = Some(input);
            let output = process
                .stdout
                .take()
                .context("Windows capture reservation output unavailable")?;
            let line = BufReader::new(output)
                .lines()
                .next_line()
                .await?
                .context("Windows service rejected capture preparation")?;
            let event: Event = serde_json::from_str(&line)?;
            if let Some((generation, failure)) = event.capture_prepare_failure {
                ensure!(
                    generation == self.generation(),
                    "Windows capture preparation generation changed"
                );
                anyhow::bail!("{}", failure.message());
            }
            ensure!(
                event.capture == Some((self.generation(), capture::RESERVED)),
                "Windows service rejected capture preparation"
            );
            *self
                .state
                .keeper
                .lock()
                .expect("capture reservation keeper") = Some(Keeper {
                _process: process,
                config_digest,
            });
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("Windows capture reservation timed out")?
    }

    pub(crate) fn validate_config(&self, yaml: &str) -> Result<()> {
        let digest: [u8; 32] = Sha256::digest(yaml.as_bytes()).into();
        ensure!(
            self.state
                .keeper
                .lock()
                .expect("capture reservation keeper")
                .as_ref()
                .is_some_and(|keeper| keeper.config_digest == digest),
            "Windows capture's prepared configuration changed"
        );
        Ok(())
    }

    pub(crate) fn active(&self) -> bool {
        let (received, latest) = *self.state.receipt.lock().expect("capture receipt");
        received == capture::ACTIVE
            && self.state.command.load(Ordering::Acquire) == capture::ACTIVE
            && latest.elapsed() < Duration::from_secs(3)
    }

    pub(crate) async fn activate(&self) -> Result<()> {
        self.wait_for(capture::PREPARED).await?;
        self.state
            .command
            .compare_exchange(
                capture::PREPARING,
                capture::ACTIVE,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map_err(|_| anyhow::anyhow!("Windows capture generation already used"))?;
        self.wait_for(capture::ACTIVE).await
    }

    pub(crate) fn release(&self) {
        self.state.command.store(capture::CLOSED, Ordering::Release);
        self.state
            .keeper
            .lock()
            .expect("capture reservation keeper")
            .take();
    }

    pub(crate) async fn closed(&self) -> Result<()> {
        self.closed_with(verify_rundown).await
    }

    async fn closed_with(&self, prove: impl AsyncFnOnce(Uuid) -> Result<(Uuid, u8)>) -> Result<()> {
        if self.wait_for(capture::CLOSED).await.is_ok() {
            return Ok(());
        }
        let proof = prove(self.generation()).await;
        let mut current = self.state.receipt.lock().expect("capture receipt");
        if current.0 == capture::CLOSED {
            return Ok(());
        }
        let receipt = proof?;
        ensure!(
            receipt == (self.generation(), capture::CLOSED),
            "Windows capture rundown receipt does not match"
        );
        *current = (capture::CLOSED, Instant::now());
        Ok(())
    }

    async fn wait_for(&self, expected: u8) -> Result<()> {
        timeout(Duration::from_secs(15), async {
            loop {
                let received = self.state.receipt.lock().expect("capture receipt").0;
                if received == expected {
                    return Ok(());
                }
                ensure!(
                    received != capture::CLOSED && received != LOST,
                    "Windows capture bridge ended"
                );
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .context("Windows capture receipt timeout")?
    }

    pub(crate) async fn monitor(
        self,
        mut input: ChildStdin,
        output: ChildStdout,
        mut log: impl FnMut(String),
    ) {
        let _ = self.monitor_inner(&mut input, output, &mut log).await;
        let mut receipt = self.state.receipt.lock().expect("capture receipt");
        if receipt.0 != capture::CLOSED {
            *receipt = (LOST, Instant::now());
        }
    }

    async fn monitor_inner(
        &self,
        input: &mut ChildStdin,
        output: ChildStdout,
        log: &mut impl FnMut(String),
    ) -> Result<()> {
        let mut wire = serde_json::to_vec(&self.request)?;
        wire.push(b'\n');
        ensure!(
            wire.len() <= 64 * 1024,
            "Windows capture request exceeds the pipe limit"
        );
        input.write_all(&wire).await?;
        let mut lines = BufReader::new(output).lines();
        let mut poll = interval(Duration::from_millis(30));
        let mut sent = capture::PREPARING;
        let mut counts = capture::Counts::default();
        loop {
            tokio::select! {
                line = lines.next_line() => {
                    let Some(line) = line? else { break };
                    let event: Event = serde_json::from_str(&line)?;
                    self.record(event.capture)?;
                    if let Some((generation, reported)) = event.capture_diagnostics {
                        ensure!(generation == self.request.generation, "Windows capture diagnostics used a stale generation");
                        if reported.filters_lost && !counts.filters_lost {
                            log(format!("Windows capture {generation} lost its WFP filters or callouts"));
                        }
                        if counts.records != reported.records || counts.endpoints != reported.endpoints || counts.identity != reported.identity {
                            log(format!(
                                "Windows capture {} rejected flows (records {}, endpoints {}, identity {})",
                                generation, reported.records, reported.endpoints, reported.identity
                            ));
                        }
                        if counts.identity_forwarded != reported.identity_forwarded {
                            log(format!(
                                "Windows capture {generation} forwarded {} flows without verified identity",
                                reported.identity_forwarded
                            ));
                        }
                        counts = reported;
                    }
                    if let Some(line) = event.line {
                        log(line);
                    }
                    ensure!(event.error.is_none() && event.exit.is_none(), "Windows capture bridge exited");
                }
                _ = poll.tick() => {
                    let command = self.state.command.load(Ordering::Acquire);
                    if command != sent {
                        input.write_u8(command).await?;
                        sent = command;
                    }
                }
            }
        }
        Ok(())
    }

    fn record(&self, receipt: Option<(Uuid, u8)>) -> Result<()> {
        let Some((generation, state)) = receipt else {
            return Ok(());
        };
        ensure!(
            generation == self.request.generation,
            "Windows capture bridge returned a stale generation"
        );
        let mut current = self.state.receipt.lock().expect("capture receipt");
        ensure!(
            state >= current.0 && state <= capture::CLOSED,
            "Invalid Windows capture receipt"
        );
        ensure!(
            state != capture::ACTIVE
                || self.state.command.load(Ordering::Acquire) >= capture::ACTIVE,
            "Windows capture activated before its owner requested it"
        );
        *current = (state, Instant::now());
        if state >= capture::PREPARED {
            self.state
                .keeper
                .lock()
                .expect("capture reservation keeper")
                .take();
        }
        Ok(())
    }
}

pub(crate) async fn verify_rundown(generation: Uuid) -> Result<(Uuid, u8)> {
    let output = timeout(
        Duration::from_secs(15),
        helper_command("--windows-capture-rundown")?
            .arg(generation.to_string())
            .output(),
    )
    .await
    .context("Windows capture rundown proof timed out")??;
    ensure!(
        output.status.success(),
        "Windows capture rundown proof unavailable"
    );
    let event: Event = serde_json::from_slice(&output.stdout)?;
    ensure!(
        event.capture == Some((generation, capture::CLOSED)) && event.error.is_none(),
        "Windows capture rundown receipt does not match"
    );
    Ok((generation, capture::CLOSED))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn application_capture_windows_terminal_loss_accepts_exact_rundown_proof() {
        let generation = Uuid::new_v4();
        let launch = CaptureLaunch::new(generation, Scope::default());
        launch.release();
        *launch.state.receipt.lock().unwrap() = (LOST, Instant::now());

        assert!(
            launch
                .closed_with(async |_| anyhow::bail!("BFE has not settled"))
                .await
                .is_err()
        );
        assert!(
            launch
                .closed_with(async |_| Ok((Uuid::new_v4(), capture::CLOSED)))
                .await
                .is_err()
        );
        launch
            .closed_with(async |requested| {
                assert_eq!(requested, generation);
                Ok((requested, capture::CLOSED))
            })
            .await
            .unwrap();
        launch
            .closed_with(async |_| panic!("fallback after verified close"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn application_capture_windows_requires_matching_ready_and_close_receipts() {
        let generation = Uuid::new_v4();
        let launch = CaptureLaunch::new(generation, Scope::default());
        assert!(launch.record(Some((generation, capture::ACTIVE))).is_err());
        assert!(
            launch
                .record(Some((Uuid::new_v4(), capture::PREPARED)))
                .is_err()
        );
        assert!(!launch.active());
        launch
            .record(Some((generation, capture::PREPARED)))
            .unwrap();

        let activate = launch.activate();
        tokio::pin!(activate);
        assert!(
            timeout(Duration::from_millis(60), &mut activate)
                .await
                .is_err()
        );
        assert!(!launch.active());
        launch.record(Some((generation, capture::ACTIVE))).unwrap();
        activate.await.unwrap();
        assert!(launch.active());

        launch.release();
        assert!(!launch.active());
        let close = launch.closed();
        tokio::pin!(close);
        assert!(
            timeout(Duration::from_millis(60), &mut close)
                .await
                .is_err()
        );
        launch.record(Some((generation, capture::CLOSED))).unwrap();
        close.await.unwrap();
    }
}
