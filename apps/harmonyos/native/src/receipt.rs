#![cfg_attr(not(any(target_env = "ohos", test)), allow(dead_code))]
use crate::scope::{ScopeCandidate, ScopeDraft, read_draft, validate_candidate, write_draft};
use anyhow::{Context, Result, ensure};
use peko_client_core::application_scope::Scope;
use peko_client_core::config::atomic_write;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, Read},
    path::{Path, PathBuf},
};

const RECEIPT: &str = "receipt.json";
const STOP_REQUEST: &str = "stop-request.json";
const CONTROLLER_FILE: &str = "controller.json";
const MAX_RECEIPT: u64 = 72 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Phase {
    Requested,
    Starting,
    Ready,
    Stopping,
    Stopped,
    Failed,
}

impl Phase {
    fn terminal(self) -> bool {
        matches!(self, Self::Stopped | Self::Failed)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Receipt {
    pub(crate) generation: String,
    pub(crate) phase: Phase,
    #[serde(flatten)]
    pub(crate) candidate: ScopeCandidate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_applied: Option<AppliedScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) applied_application_rules: Option<crate::application_rules::RulesVersion>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct AppliedScope {
    pub(crate) generation: String,
    pub(crate) scope: Scope,
}

pub(crate) struct Lease {
    dir: PathBuf,
    receipt: Receipt,
    live: Option<File>,
    _exclusive: File,
}

pub(crate) struct Control {
    root: PathBuf,
    _exclusive: File,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum StopAction {
    Stale = 0,
    Request = 1,
    Waiting = 2,
    Stopped = 3,
}

#[derive(Deserialize, Serialize)]
struct StopRequest {
    generation: String,
    acknowledged: bool,
}

impl Control {
    pub(crate) fn acquire(root: &Path) -> Result<Option<Self>> {
        ensure!(root.is_absolute(), "Missing application files directory");
        let dir = root.join("vpn");
        fs::create_dir_all(&dir)?;
        let Some(exclusive) = try_lock(&dir.join("controller.lock"))? else {
            return Ok(None);
        };
        Ok(Some(Self {
            root: root.into(),
            _exclusive: exclusive,
        }))
    }

    pub(crate) fn save_scope(&self, expected: &str, scope: &Scope) -> Result<Option<ScopeDraft>> {
        let current = read_draft(&self.root)?;
        if current.revision != expected {
            return Ok(None);
        }
        let revision = current
            .revision
            .parse::<u64>()?
            .checked_add(1)
            .context("Scope revision exhausted")?;
        let draft = ScopeDraft {
            revision: revision.to_string(),
            scope: scope.clone(),
        };
        write_draft(&self.root, &draft)?;
        Ok(Some(draft))
    }

    pub(crate) fn reserve(
        &self,
        generation: &str,
        expected: &str,
        candidate: ScopeCandidate,
    ) -> Result<bool> {
        let draft = read_draft(&self.root)?;
        if draft.revision != expected {
            return Ok(false);
        }
        ensure!(
            candidate.matches_draft(&draft.scope),
            "VPN candidate does not match the stored scope"
        );
        reserve(&self.root, generation, candidate)?;
        Ok(true)
    }

    pub(crate) fn prepare_stop(&self, generation: &str, failed_only: bool) -> Result<StopAction> {
        ensure!(valid_generation(generation), "Invalid VPN generation");
        let dir = self.root.join("vpn");
        let Some(current) =
            read_receipt(&self.root)?.filter(|receipt| receipt.generation == generation)
        else {
            return Ok(StopAction::Stale);
        };
        let requested = read_stop_request(&dir, generation)?;
        if requested.as_ref().is_some_and(|stop| stop.acknowledged) {
            return self.settle_stop(generation);
        }
        if current.phase == Phase::Stopped {
            return Ok(StopAction::Stopped);
        }
        if failed_only && !matches!(current.phase, Phase::Requested | Phase::Failed) {
            return Ok(StopAction::Stale);
        }
        if current.phase == Phase::Requested {
            if let Some(_extension) = try_lock(&dir.join("extension.lock"))? {
                let mut current = read_record(&dir)?.context("Missing VPN reservation")?;
                if current.phase == Phase::Requested {
                    // Fence delayed onCreate before sending an unqualified stop.
                    current.phase = Phase::Failed;
                    current.candidate = ScopeCandidate::default();
                    write_record(&dir, &current)?;
                } else if failed_only {
                    return Ok(StopAction::Stale);
                }
            } else if failed_only {
                return Ok(StopAction::Stale);
            }
        }
        write_stop_request(&dir, generation, false)?;
        Ok(StopAction::Request)
    }

    pub(crate) fn finish_stop(&self, generation: &str) -> Result<StopAction> {
        let dir = self.root.join("vpn");
        ensure!(
            read_stop_request(&dir, generation)?.is_some()
                && read_record(&dir)?.is_some_and(|receipt| receipt.generation == generation),
            "VPN stop is no longer current"
        );
        write_stop_request(&dir, generation, true)?;
        self.settle_stop(generation)
    }

    fn settle_stop(&self, generation: &str) -> Result<StopAction> {
        let dir = self.root.join("vpn");
        Ok(match settle_stop_record(&dir, generation)? {
            Some(_) => StopAction::Stopped,
            None => StopAction::Waiting,
        })
    }
}

pub(crate) fn reserve(root: &Path, generation: &str, candidate: ScopeCandidate) -> Result<()> {
    candidate.validate()?;
    let (dir, _exclusive) = lock_extension(root, generation)?;
    let previous = read_record(&dir)?;
    ensure!(
        previous.as_ref().is_none_or(|record| {
            record.phase == Phase::Stopped && record.generation != generation
        }),
        "The previous VPN request needs cleanup"
    );
    if let Some(previous) = &previous {
        ensure!(
            read_stop_request(&dir, &previous.generation)?.is_none_or(|stop| stop.acknowledged),
            "The platform VPN stop still needs confirmation"
        );
    }
    if let Some(previous) = &previous {
        let _ = fs::remove_file(live_path(&dir, &previous.generation));
    }
    write_record(
        &dir,
        &Receipt {
            generation: generation.into(),
            phase: Phase::Requested,
            candidate,
            last_applied: previous.and_then(|record| record.last_applied),
            applied_application_rules: None,
        },
    )
}

#[cfg(test)]
pub(crate) fn retire(root: &Path, generation: &str, failed: bool) -> Result<()> {
    let (dir, _exclusive) = lock_extension(root, generation)?;
    let current = read_record(&dir)?
        .filter(|record| record.generation == generation)
        .context("VPN generation changed")?;
    let phase = if failed {
        Phase::Failed
    } else {
        Phase::Stopped
    };
    retire_record(&dir, current, phase)?;
    Ok(())
}

fn settle_stop_record(dir: &Path, generation: &str) -> Result<Option<Receipt>> {
    let Some(_extension) = try_lock(&dir.join("extension.lock"))? else {
        return Ok(None);
    };
    let Some(current) = read_record(dir)?.filter(|record| record.generation == generation) else {
        return Ok(None);
    };
    if current.phase == Phase::Stopped {
        return Ok(Some(current));
    }
    Ok(Some(retire_record(dir, current, Phase::Stopped)?))
}

fn retire_record(dir: &Path, mut current: Receipt, phase: Phase) -> Result<Receipt> {
    ensure!(
        current.phase != Phase::Stopped || phase == Phase::Stopped,
        "VPN cleanup already confirmed"
    );
    current.phase = phase;
    current.applied_application_rules = None;
    current.candidate = ScopeCandidate::default();
    let _ = fs::remove_file(dir.join(CONTROLLER_FILE));
    write_record(dir, &current)?;
    Ok(current)
}

impl Lease {
    pub(crate) fn begin(root: &Path, generation: &str) -> Result<Self> {
        let (dir, exclusive) = lock_extension(root, generation)?;
        let mut receipt = read_record(&dir)?
            .filter(|record| record.phase == Phase::Requested && record.generation == generation)
            .context("The VPN start request is no longer current")?;
        ensure!(
            read_stop_request(&dir, generation)?.is_none(),
            "The VPN start request is being stopped"
        );
        receipt.phase = Phase::Starting;
        let live = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(live_path(&dir, generation))?;
        let lease = Self {
            dir,
            live: Some(live),
            _exclusive: exclusive,
            receipt,
        };
        lease
            .live
            .as_ref()
            .expect("Lease has a live file")
            .try_lock()?;
        write_record(&lease.dir, &lease.receipt)?;
        Ok(lease)
    }

    pub(crate) fn publish(&mut self, phase: Phase) -> Result<()> {
        self.transition(phase, None)
    }

    pub(crate) fn publish_ready(
        &mut self,
        rules: Option<crate::application_rules::RulesVersion>,
    ) -> Result<()> {
        self.transition(Phase::Ready, rules)
    }

    fn transition(
        &mut self,
        phase: Phase,
        rules: Option<crate::application_rules::RulesVersion>,
    ) -> Result<()> {
        use Phase::*;
        ensure!(
            matches!(
                (self.receipt.phase, phase),
                (Starting, Ready | Stopping) | (Ready, Stopping) | (Stopping, Stopped | Failed)
            ),
            "Invalid VPN receipt transition"
        );
        let mut record = self.receipt.clone();
        record.phase = phase;
        record.applied_application_rules = rules;
        if phase == Ready {
            record.last_applied = Some(AppliedScope {
                generation: record.generation.clone(),
                scope: record.candidate.scope.clone(),
            });
        } else if phase.terminal() {
            record.candidate = ScopeCandidate::default();
        }
        write_record(&self.dir, &record)?;
        self.receipt = record;
        Ok(())
    }

    pub(crate) fn phase(&self) -> Phase {
        self.receipt.phase
    }

    pub(crate) fn candidate(&self) -> &ScopeCandidate {
        &self.receipt.candidate
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.live.take();
        let _ = fs::remove_file(live_path(&self.dir, &self.receipt.generation));
    }
}

pub(crate) fn read_receipt(root: &Path) -> Result<Option<Receipt>> {
    let dir = root.join("vpn");
    let Some(mut record) = read_record(&dir)? else {
        return Ok(None);
    };
    if !record.phase.terminal() && record.phase != Phase::Requested {
        let live = OpenOptions::new()
            .read(true)
            .write(true)
            .open(live_path(&dir, &record.generation));
        match live {
            Ok(file) => match file.try_lock() {
                Ok(()) => record.phase = Phase::Failed,
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(error)) => return Err(error.into()),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => record.phase = Phase::Failed,
            Err(error) => return Err(error.into()),
        }
    }
    if let Some(stop) = read_stop_request(&dir, &record.generation)? {
        if stop.acknowledged && record.phase != Phase::Stopped {
            // A controller may exit after confirmation while the Extension still owns its lock.
            if let Some(stopped) = settle_stop_record(&dir, &record.generation)? {
                return Ok(Some(stopped));
            }
            record.phase = Phase::Stopping;
        } else if !stop.acknowledged && record.phase == Phase::Stopped {
            record.phase = Phase::Failed;
        }
    }
    if record.phase != Phase::Ready {
        record.applied_application_rules = None;
    }
    Ok(Some(record))
}

pub(crate) fn valid_generation(generation: &str) -> bool {
    generation.len() == 32
        && generation
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn live_path(dir: &Path, generation: &str) -> PathBuf {
    dir.join(format!("{generation}.lock"))
}

fn lock_extension(root: &Path, generation: &str) -> Result<(PathBuf, File)> {
    ensure!(
        root.is_absolute() && valid_generation(generation),
        "Invalid VPN generation"
    );
    let dir = root.join("vpn");
    fs::create_dir_all(&dir)?;
    let lock = try_lock(&dir.join("extension.lock"))?.context("VPN Extension is already active")?;
    Ok((dir, lock))
}

fn try_lock(path: &Path) -> Result<Option<File>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

fn write_stop_request(dir: &Path, generation: &str, acknowledged: bool) -> Result<()> {
    let request = StopRequest {
        generation: generation.into(),
        acknowledged,
    };
    atomic_write(&dir.join(STOP_REQUEST), &serde_json::to_vec(&request)?)
}

fn read_stop_request(dir: &Path, generation: &str) -> Result<Option<StopRequest>> {
    let file = match File::open(dir.join(STOP_REQUEST)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(513).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 512, "Oversized VPN stop request");
    let request: StopRequest = serde_json::from_slice(&bytes)?;
    ensure!(
        valid_generation(&request.generation),
        "Invalid VPN stop request"
    );
    Ok((request.generation == generation).then_some(request))
}

fn write_record(dir: &Path, record: &Receipt) -> Result<()> {
    atomic_write(&dir.join(RECEIPT), &serde_json::to_vec(record)?)
}

fn read_record(dir: &Path) -> Result<Option<Receipt>> {
    let file = match File::open(dir.join(RECEIPT)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut bytes = Vec::new();
    file.take(MAX_RECEIPT + 1).read_to_end(&mut bytes)?;
    ensure!((bytes.len() as u64) <= MAX_RECEIPT, "Oversized VPN receipt");
    let record: Receipt = serde_json::from_slice(&bytes)?;
    ensure!(valid_generation(&record.generation), "Invalid VPN receipt");
    record.candidate.validate()?;
    if let Some(applied) = &record.last_applied {
        ensure!(
            valid_generation(&applied.generation),
            "Invalid applied VPN generation"
        );
        validate_candidate(&applied.scope)?;
    }
    Ok(Some(record))
}
