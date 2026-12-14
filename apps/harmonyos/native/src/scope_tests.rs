use crate::receipt::{self, Control, Lease, Phase, StopAction};
use crate::scope::{ScopeCandidate, read_draft, verified_scope};
use peko_client_core::application_scope::{Scope, ScopeMode};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::path::Path;

#[test]
fn harmony_scope_rejects_stale_edits_and_reservations() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let all = Scope::default();
    let only = Scope {
        mode: ScopeMode::Only,
        app_ids: BTreeSet::from(["org.example.one".into()]),
    };
    std::fs::write(
        path.join("application-scope.json"),
        serde_json::to_vec(&all).unwrap(),
    )
    .unwrap();
    let first_window = read_draft(path).unwrap();
    let second_window = read_draft(path).unwrap();
    assert_eq!(first_window.scope, all);

    let control = Control::acquire(path).unwrap().unwrap();
    let saved = control
        .save_scope(&second_window.revision, &only)
        .unwrap()
        .unwrap();
    assert!(
        control
            .save_scope(&first_window.revision, &all)
            .unwrap()
            .is_none()
    );
    assert!(
        !control
            .reserve(
                &"a".repeat(32),
                &first_window.revision,
                ScopeCandidate::default()
            )
            .unwrap()
    );
    assert!(receipt::read_receipt(path).unwrap().is_none());
    assert!(
        control
            .reserve(&"a".repeat(32), &saved.revision, ScopeCandidate::default())
            .is_err()
    );
    let verified = ScopeCandidate::resolve(&only, &only.app_ids, &BTreeSet::new(), 26).unwrap();
    assert!(
        control
            .reserve(&"b".repeat(32), &saved.revision, verified)
            .unwrap()
    );

    assert!(Control::acquire(path).unwrap().is_none());
    drop(control);
    let other = Control::acquire(path).unwrap().unwrap();
    assert!(other.save_scope(&saved.revision, &all).unwrap().is_some());
    let lease = Lease::begin(path, &"b".repeat(32)).unwrap();
    assert_eq!(lease.candidate().scope, only);
}

#[test]
fn harmony_scope_stop_authority_covers_os_ack_and_native_teardown() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let first = "a".repeat(32);
    let second = "b".repeat(32);
    let draft = read_draft(path).unwrap();
    let control = Control::acquire(path).unwrap().unwrap();
    assert!(
        control
            .reserve(&first, &draft.revision, ScopeCandidate::default())
            .unwrap()
    );
    let mut lease = Lease::begin(path, &first).unwrap();
    lease.publish(Phase::Ready).unwrap();
    assert_eq!(
        control.prepare_stop(&first, true).unwrap(),
        StopAction::Stale
    );
    assert_eq!(
        control.prepare_stop(&first, false).unwrap(),
        StopAction::Request
    );
    assert!(Control::acquire(path).unwrap().is_none());
    assert_eq!(control.finish_stop(&first).unwrap(), StopAction::Waiting);
    drop(control);
    let other = Control::acquire(path).unwrap().unwrap();
    assert_eq!(
        other.prepare_stop(&first, false).unwrap(),
        StopAction::Waiting
    );
    assert_eq!(
        receipt::read_receipt(path).unwrap().unwrap().phase,
        Phase::Stopping
    );
    assert!(
        other
            .reserve(&second, &draft.revision, ScopeCandidate::default())
            .is_err()
    );
    lease.publish(Phase::Stopping).unwrap();
    lease.publish(Phase::Stopped).unwrap();
    drop(lease);
    assert!(
        other
            .reserve(&second, &draft.revision, ScopeCandidate::default())
            .unwrap()
    );
    assert_eq!(
        other.prepare_stop(&first, false).unwrap(),
        StopAction::Stale
    );
    assert_eq!(
        receipt::read_receipt(path).unwrap().unwrap().generation,
        second
    );
}

#[test]
fn harmony_scope_recovers_unacknowledged_stop_after_controller_exit() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let first = "a".repeat(32);
    let second = "b".repeat(32);
    let draft = read_draft(path).unwrap();
    let control = Control::acquire(path).unwrap().unwrap();
    assert!(
        control
            .reserve(&first, &draft.revision, ScopeCandidate::default())
            .unwrap()
    );
    let mut lease = Lease::begin(path, &first).unwrap();
    lease.publish(Phase::Ready).unwrap();
    assert_eq!(
        control.prepare_stop(&first, false).unwrap(),
        StopAction::Request
    );
    drop(control);
    lease.publish(Phase::Stopping).unwrap();
    lease.publish(Phase::Stopped).unwrap();
    drop(lease);

    let reopened = Control::acquire(path).unwrap().unwrap();
    assert_eq!(
        receipt::read_receipt(path).unwrap().unwrap().phase,
        Phase::Failed
    );
    assert!(
        reopened
            .reserve(&second, &draft.revision, ScopeCandidate::default())
            .is_err()
    );
    assert_eq!(
        reopened.prepare_stop(&first, true).unwrap(),
        StopAction::Request
    );
    assert_eq!(reopened.finish_stop(&first).unwrap(), StopAction::Stopped);
    assert!(
        reopened
            .reserve(&second, &draft.revision, ScopeCandidate::default())
            .unwrap()
    );
}

fn hold_extension_admission_lock(root: &Path) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("vpn/extension.lock"))
        .unwrap();
    file.try_lock().unwrap();
    file
}

#[test]
fn harmony_scope_reopens_acknowledged_stop_before_starting() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let first = "a".repeat(32);
    let second = "b".repeat(32);
    let control = Control::acquire(path).unwrap().unwrap();
    assert!(
        control
            .reserve(&first, "0", ScopeCandidate::default())
            .unwrap()
    );
    let admitting = hold_extension_admission_lock(path);
    assert_eq!(
        control.prepare_stop(&first, false).unwrap(),
        StopAction::Request
    );
    assert_eq!(control.finish_stop(&first).unwrap(), StopAction::Waiting);
    drop(control);
    assert_eq!(
        receipt::read_receipt(path).unwrap().unwrap().phase,
        Phase::Stopping
    );

    drop(admitting);
    let stopped = receipt::read_receipt(path).unwrap().unwrap();
    assert_eq!(stopped.generation, first);
    assert_eq!(stopped.phase, Phase::Stopped);
    assert!(stopped.last_applied.is_none());
    let reopened = Control::acquire(path).unwrap().unwrap();
    assert_eq!(
        reopened.prepare_stop(&first, false).unwrap(),
        StopAction::Stopped
    );
    assert!(
        reopened
            .reserve(&second, "0", ScopeCandidate::default())
            .unwrap()
    );
    let mut replacement = Lease::begin(path, &second).unwrap();
    replacement.publish(Phase::Ready).unwrap();
    assert_eq!(
        reopened.prepare_stop(&first, false).unwrap(),
        StopAction::Stale
    );
    let ready = receipt::read_receipt(path).unwrap().unwrap();
    assert_eq!(ready.generation, second);
    assert_eq!(ready.phase, Phase::Ready);
}

#[test]
fn harmony_scope_stop_intent_rejects_delayed_extension_admission() {
    for acknowledged in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path();
        let first = "a".repeat(32);
        let control = Control::acquire(path).unwrap().unwrap();
        assert!(
            control
                .reserve(&first, "0", ScopeCandidate::default())
                .unwrap()
        );
        let admitting = hold_extension_admission_lock(path);
        assert_eq!(
            control.prepare_stop(&first, false).unwrap(),
            StopAction::Request
        );
        if acknowledged {
            assert_eq!(control.finish_stop(&first).unwrap(), StopAction::Waiting);
        }
        drop(admitting);
        assert!(Lease::begin(path, &first).is_err());
        assert!(!path.join("vpn").join(format!("{first}.lock")).exists());
    }
}

#[test]
fn harmony_scope_validates_bundle_names_and_limits_for_the_running_api() {
    let names: BTreeSet<String> = (0..257).map(|id| format!("org.example.app_{id}")).collect();
    for (api, count, accepts) in [
        (22, 64, true),
        (22, 65, false),
        (23, 65, true),
        (26, 256, true),
        (26, 257, false),
    ] {
        let scope = Scope {
            mode: ScopeMode::Only,
            app_ids: names.iter().take(count).cloned().collect(),
        };
        assert_eq!(
            verified_scope(&scope, &names, &BTreeSet::new(), api).is_ok(),
            accepts
        );
    }
    for name in [
        "x",
        "1org.example.app",
        "org.example/a",
        "org..app",
        "org.example.中文",
    ] {
        let app_ids = BTreeSet::from([name.to_owned()]);
        let scope = Scope {
            mode: ScopeMode::Exclude,
            app_ids: app_ids.clone(),
        };
        assert!(
            verified_scope(&scope, &app_ids, &BTreeSet::new(), 26).is_err(),
            "{name}"
        );
    }
}

#[test]
fn harmony_scope_keeps_saved_rows_when_identities_are_unknown() {
    let verified = BTreeSet::from(["org.example.installed".to_owned()]);
    let mut scope = Scope {
        mode: ScopeMode::Exclude,
        app_ids: verified.clone(),
    };
    let previous = verified_scope(&scope, &verified, &BTreeSet::new(), 26).unwrap();
    scope.app_ids.insert("org.example.hidden".into());
    assert!(verified_scope(&scope, &verified, &BTreeSet::new(), 26).is_err());
    assert_eq!(previous.app_ids, verified);
    assert_eq!(scope.app_ids.len(), 2);
    let absent = BTreeSet::from(["org.example.hidden".to_owned()]);
    assert_eq!(
        verified_scope(&scope, &verified, &absent, 26).unwrap(),
        previous
    );
}

#[test]
fn harmony_scope_reconnect_keeps_last_applied_on_failure() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let first = "a".repeat(32);
    let cancelled = "b".repeat(32);
    let rejected = "c".repeat(32);
    let restored = "d".repeat(32);
    let previous = Scope::default();
    let draft = Scope {
        mode: ScopeMode::Only,
        app_ids: BTreeSet::from(["org.example.one".into(), "org.example.removed".into()]),
    };
    let verified = BTreeSet::from(["org.example.one".into()]);
    let absent = BTreeSet::from(["org.example.removed".into()]);
    let candidate = ScopeCandidate::resolve(&draft, &verified, &absent, 26).unwrap();

    assert_eq!(read_draft(dir).unwrap().scope, previous);
    receipt::reserve(dir, &first, ScopeCandidate::default()).unwrap();
    let mut lease = Lease::begin(dir, &first).unwrap();
    lease.publish(Phase::Ready).unwrap();
    Control::acquire(dir)
        .unwrap()
        .unwrap()
        .save_scope("0", &draft)
        .unwrap()
        .unwrap();
    assert!(receipt::reserve(dir, &cancelled, candidate.clone()).is_err());
    let active = receipt::read_receipt(dir).unwrap().unwrap();
    assert_eq!(active.phase, Phase::Ready);
    assert_eq!(active.last_applied.unwrap().generation, first);
    assert_eq!(read_draft(dir).unwrap().scope, draft);

    // An explicit disconnect has completed; authorization rejects the first retry.
    lease.publish(Phase::Stopping).unwrap();
    lease.publish(Phase::Stopped).unwrap();
    drop(lease);
    receipt::reserve(dir, &cancelled, candidate.clone()).unwrap();
    receipt::retire(dir, &cancelled, false).unwrap();
    assert!(Lease::begin(dir, &cancelled).is_err());

    // The system rejects creation after the next extension has started.
    receipt::reserve(dir, &rejected, candidate.clone()).unwrap();
    let mut lease = Lease::begin(dir, &rejected).unwrap();
    assert_eq!(lease.candidate().scope.app_ids, verified);
    assert_eq!(lease.candidate().confirmed_absent, absent);
    lease.publish(Phase::Stopping).unwrap();
    lease.publish(Phase::Failed).unwrap();
    drop(lease);
    let failed = receipt::read_receipt(dir).unwrap().unwrap();
    assert_eq!(failed.phase, Phase::Failed);
    assert!(failed.candidate.confirmed_absent.is_empty());
    let applied = failed.last_applied.unwrap();
    assert_eq!(applied.generation, first);
    assert_eq!(applied.scope, previous);
    assert_eq!(read_draft(dir).unwrap().scope, draft);
    assert!(receipt::reserve(dir, &restored, ScopeCandidate::default()).is_err());
    receipt::retire(dir, &rejected, false).unwrap();

    // A controlled retry with the prior scope proves recovery only at ready.
    receipt::reserve(dir, &restored, ScopeCandidate::default()).unwrap();
    let mut lease = Lease::begin(dir, &restored).unwrap();
    assert_eq!(
        receipt::read_receipt(dir)
            .unwrap()
            .unwrap()
            .last_applied
            .unwrap()
            .generation,
        first
    );
    lease.publish(Phase::Ready).unwrap();
    let applied = receipt::read_receipt(dir)
        .unwrap()
        .unwrap()
        .last_applied
        .unwrap();
    assert_eq!(applied.generation, restored);
    assert_eq!(applied.scope, previous);
    assert_eq!(read_draft(dir).unwrap().scope, draft);
}
