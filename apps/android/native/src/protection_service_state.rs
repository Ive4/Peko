use anyhow::{Result, anyhow};
use peko_mobile_runtime::core::claude_check::guard::Snapshot;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc::UnboundedSender;

const PENDING: u8 = 0;
const APPLIED: u8 = 1;
const EXPIRED: u8 = 2;

pub(crate) struct RequestTracker {
    generation: AtomicU64,
}

impl RequestTracker {
    pub(crate) const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
        }
    }

    pub(crate) fn bump(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub(crate) fn issue(&self, timeout: Duration) -> (u64, Instant, Arc<RequestGate>) {
        let generation = self.bump();
        let deadline = Instant::now() + timeout;
        (generation, deadline, Arc::new(RequestGate::new()))
    }

    pub(crate) fn is_current(&self, generation: u64, deadline: Instant) -> bool {
        self.generation.load(Ordering::Acquire) == generation && Instant::now() < deadline
    }
}

pub(crate) struct RequestGate(AtomicU8);

impl RequestGate {
    pub(crate) fn new() -> Self {
        Self(AtomicU8::new(PENDING))
    }

    pub(crate) fn is_expired(&self) -> bool {
        self.0.load(Ordering::Acquire) == EXPIRED
    }

    pub(crate) fn try_claim(
        &self,
        tracker: &RequestTracker,
        generation: u64,
        deadline: Instant,
    ) -> bool {
        if !tracker.is_current(generation, deadline) {
            let _ = self
                .0
                .compare_exchange(PENDING, EXPIRED, Ordering::AcqRel, Ordering::Acquire);
            return false;
        }
        self.0
            .compare_exchange(PENDING, APPLIED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(crate) fn expire_or_applied(&self) -> bool {
        match self
            .0
            .compare_exchange(PENDING, EXPIRED, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => false,
            Err(state) => state == APPLIED,
        }
    }
}

pub(crate) fn acknowledge_stopped_pause<T>(
    enabled: bool,
    commands: Option<&UnboundedSender<T>>,
    state: &Mutex<(bool, Snapshot)>,
) -> Result<bool> {
    if !enabled && commands.is_none_or(UnboundedSender::is_closed) {
        *state.lock().map_err(|_| anyhow!("保护状态不可用"))? = (false, Snapshot::default());
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pausing_a_stopped_worker_clears_its_previous_failure_snapshot() {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel::<()>();
        drop(receiver);
        for commands in [Some(&sender), None] {
            let state = Mutex::new((
                true,
                Snapshot {
                    connected: true,
                    error: "fixture worker failure".into(),
                    ..Default::default()
                },
            ));
            assert!(!acknowledge_stopped_pause(true, commands, &state).unwrap());
            assert_eq!(state.lock().unwrap().1.error, "fixture worker failure");
            assert!(acknowledge_stopped_pause(false, commands, &state).unwrap());
            let snapshot = state.lock().unwrap();
            assert!(!snapshot.0);
            assert!(!snapshot.1.connected);
            assert!(snapshot.1.error.is_empty());
        }
    }

    #[test]
    fn pause_must_get_an_acknowledgment_from_a_running_worker() {
        let (sender, _receiver) = tokio::sync::mpsc::unbounded_channel::<()>();
        let state = Mutex::new((
            true,
            Snapshot {
                error: "fixture live worker failure".into(),
                ..Default::default()
            },
        ));
        assert!(!acknowledge_stopped_pause(false, Some(&sender), &state).unwrap());
        let snapshot = state.lock().unwrap();
        assert!(snapshot.0);
        assert_eq!(snapshot.1.error, "fixture live worker failure");
    }

    #[test]
    fn expired_or_superseded_request_cannot_apply_late() {
        let tracker = RequestTracker::new();
        let (gen1, deadline1, gate1) = tracker.issue(Duration::from_secs(3));
        // Caller times out and marks gate1 expired before worker reaches it.
        assert!(!gate1.expire_or_applied());
        assert!(gate1.is_expired());
        assert!(!gate1.try_claim(&tracker, gen1, deadline1));

        // A newer request supersedes an older in-flight request even before its deadline.
        let (gen2, deadline2, gate2) = tracker.issue(Duration::from_secs(3));
        let (gen3, deadline3, gate3) = tracker.issue(Duration::from_secs(3));
        assert!(!gate2.try_claim(&tracker, gen2, deadline2));
        assert!(gate2.is_expired());
        assert!(gate3.try_claim(&tracker, gen3, deadline3));
        // If timeout fires right after worker claimed gate3, caller sees it applied.
        assert!(gate3.expire_or_applied());

        // Past-deadline request cannot claim even without a newer generation.
        let (gen4, _, gate4) = tracker.issue(Duration::from_secs(3));
        let expired_deadline = Instant::now() - Duration::from_millis(1);
        assert!(!gate4.try_claim(&tracker, gen4, expired_deadline));
        assert!(gate4.is_expired());
    }
}
