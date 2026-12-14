use crate::{
    application_rules::{self, OwnerCapability, PreparedRules, SaveRules},
    core::{CoreAbi, NativeCore},
    owner_requests::{OwnerAnswer, OwnerRequest, OwnerRequests},
    profile::{lock_profile, prepare_saved_for_core, prepare_saved_with_owners},
    receipt::{self, Control, Lease, Phase},
    scope,
};
use anyhow::{Context, Result, anyhow, ensure};
use peko_client_core::{application_scope::Scope, config::atomic_write};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs::File,
    io::ErrorKind,
    os::fd::FromRawFd,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

unsafe extern "C" {
    fn peko_harmony_meow_available() -> c_int;
    fn peko_harmony_meow_run(
        settings: *const c_char,
        cancelled: extern "C" fn(*const c_void) -> c_int,
        context: *const c_void,
    ) -> *mut c_char;
    fn peko_harmony_meow_attach(fd: c_int, settings: *const c_char) -> *mut c_char;
    fn peko_harmony_meow_h2_available() -> c_int;
    fn peko_harmony_meow_attach_h2(
        fd: c_int,
        settings: *const c_char,
        generation: *const c_char,
    ) -> *mut c_char;
    fn peko_harmony_meow_take_owners_h2(generation: *const c_char) -> *mut c_char;
    fn peko_harmony_meow_resolve_owner_h2(
        generation: *const c_char,
        id: u32,
        uid: i32,
        bundle: *const c_char,
    );
    fn peko_harmony_meow_tun_active() -> c_int;
    fn peko_harmony_meow_stop_tun();
    fn peko_harmony_meow_stop_core();
    fn peko_harmony_meow_free(value: *mut c_char);
}

struct Meow;

impl Meow {
    fn available() -> bool {
        // SAFETY: The loader resolves the H1 ABI before any Core call and pins the handle.
        unsafe { peko_harmony_meow_available() != 0 }
    }

    fn owners_available() -> bool {
        // SAFETY: The pinned loader checks the complete optional H2 ABI.
        unsafe { peko_harmony_meow_h2_available() != 0 }
    }

    fn active() -> bool {
        // SAFETY: Called after successful H1 initialization and while the handle is pinned.
        unsafe { peko_harmony_meow_tun_active() != 0 }
    }

    fn result(value: *mut c_char) -> Result<()> {
        if !value.is_null() {
            // SAFETY: A non-null H1 operation result is owned by the caller and freed once
            // through the allocator in the same pinned library.
            unsafe { peko_harmony_meow_free(value) };
            anyhow::bail!("Embedded Meow operation failed");
        }
        Ok(())
    }
}

extern "C" fn cancelled_flag(context: *const c_void) -> c_int {
    // SAFETY: The blocking run call retains this borrowed AtomicBool until it returns.
    c_int::from(unsafe { &*context.cast::<AtomicBool>() }.load(Ordering::Acquire))
}

impl CoreAbi for Meow {
    fn run(&self, settings: &str, cancelled: &AtomicBool) -> Result<()> {
        let settings = CString::new(settings)?;
        // SAFETY: The worker keeps both the terminated settings and cancellation flag
        // alive until the blocking call returns. Meow calls back only within that call.
        Self::result(unsafe {
            peko_harmony_meow_run(
                settings.as_ptr(),
                cancelled_flag,
                (cancelled as *const AtomicBool).cast(),
            )
        })
    }

    fn start_tun(&self, fd: i32, settings: &str, generation: Option<&str>) -> Result<()> {
        let settings = CString::new(settings)?;
        let generation = generation.map(CString::new).transpose()?;
        // SAFETY: The descriptor and terminated strings are live for the call.
        // Both versions borrow the descriptor and own only their own duplicate.
        Self::result(unsafe {
            if let Some(generation) = generation {
                peko_harmony_meow_attach_h2(fd, settings.as_ptr(), generation.as_ptr())
            } else {
                peko_harmony_meow_attach(fd, settings.as_ptr())
            }
        })
    }

    fn stop_tun(&self) {
        // SAFETY: The session serializes attach and stop calls and keeps the library loaded.
        unsafe { peko_harmony_meow_stop_tun() };
    }

    fn stop_core(&self) {
        // SAFETY: This ABI is thread-safe and the worker keeps the callback context alive.
        unsafe { peko_harmony_meow_stop_core() };
    }
}

struct Session {
    generation: String,
    cancelled: Arc<AtomicBool>,
    publish_ready: Mutex<()>,
    state: Mutex<State>,
}

struct State {
    root: PathBuf,
    lease: Lease,
    core: NativeCore<Meow, File>,
    prepared: Option<Prepared>,
    owners: PreparedRules,
    owner_requests: OwnerRequests,
}

struct Prepared {
    ipv6: bool,
    rules: PreparedRules,
}

impl Session {
    fn cancel(&self) {
        let _ready = lock_publish_ready(self);
        self.cancelled.store(true, Ordering::Release);
    }
}

static ACTIVE: Mutex<Option<Arc<Session>>> = Mutex::new(None);

fn active_guard() -> MutexGuard<'static, Option<Arc<Session>>> {
    // ACTIVE holds only Option<Arc<Session>>, swapped in a single step after setup/teardown.
    ACTIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn lock_publish_ready(session: &Session) -> MutexGuard<'_, ()> {
    session
        .publish_ready
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn lock_state(session: &Session) -> Result<MutexGuard<'_, State>> {
    session
        .state
        .lock()
        .map_err(|_| anyhow!("VPN session state is poisoned"))
}

fn recover_state(session: &Session) -> MutexGuard<'_, State> {
    session.state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn session(generation: &str) -> Result<Arc<Session>> {
    active_guard()
        .as_ref()
        .filter(|session| session.generation == generation)
        .cloned()
        .context("VPN generation is no longer current")
}

fn ffi(operation: impl FnOnce() -> Result<c_int>) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(operation)) {
        Ok(Ok(result)) => result,
        _ => -1,
    }
}

fn input<'a>(ptr: *const c_char) -> Result<&'a str> {
    ensure!(!ptr.is_null(), "Missing VPN argument");
    // SAFETY: The N-API worker owns this checked NUL-terminated input for the call.
    Ok(unsafe { CStr::from_ptr(ptr) }.to_str()?)
}

fn output_json(value: &impl Serialize, output: *mut c_char, capacity: usize) -> Result<c_int> {
    let encoded = serde_json::to_vec(value)?;
    ensure!(
        !output.is_null() && capacity > encoded.len(),
        "Invalid VPN output buffer"
    );
    // SAFETY: N-API owns the writable buffer for the duration of the call.
    unsafe {
        output
            .cast::<u8>()
            .copy_from_nonoverlapping(encoded.as_ptr(), encoded.len());
        *output.add(encoded.len()) = 0;
    }
    Ok(0)
}

#[derive(Deserialize)]
struct ScopeResolution {
    scope: Scope,
    verified: BTreeSet<String>,
    confirmed_absent: BTreeSet<String>,
    api_version: u32,
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_scope_read(
    root: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        output_json(
            &scope::read_draft(Path::new(input(root)?))?,
            output,
            capacity,
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_control(root: *const c_char, output: *mut *const Control) -> c_int {
    ffi(|| {
        ensure!(!output.is_null(), "Missing VPN controller output");
        let control = Control::acquire(Path::new(input(root)?))?.map(Arc::new);
        let opened = control.is_some();
        // SAFETY: The N-API worker passes a writable pointer slot and owns the Arc returned here.
        unsafe { *output = control.map_or(std::ptr::null(), Arc::into_raw) };
        Ok(c_int::from(opened))
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_control_retain(control: *const Control) {
    // SAFETY: N-API retains a live reference before lending the controller to a worker.
    unsafe { Arc::increment_strong_count(control) };
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_control_release(control: *const Control) {
    // SAFETY: Each non-null owned N-API reference is released exactly once.
    unsafe { Arc::decrement_strong_count(control) };
}

fn control_ref<'a>(control: *const Control) -> Result<&'a Control> {
    // SAFETY: The N-API worker holds its owned reference through this call.
    unsafe { control.as_ref() }.context("Missing VPN controller")
}

#[derive(Deserialize)]
struct ScopeEdit {
    revision: String,
    scope: Scope,
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_scope_save(
    control: *const Control,
    draft: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let edit: ScopeEdit = serde_json::from_str(input(draft)?)?;
        let saved = control_ref(control)?.save_scope(&edit.revision, &edit.scope)?;
        output_json(&saved, output, capacity)
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_scope_resolve(
    evidence: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let evidence: ScopeResolution = serde_json::from_str(input(evidence)?)?;
        let resolved = scope::ScopeCandidate::resolve(
            &evidence.scope,
            &evidence.verified,
            &evidence.confirmed_absent,
            evidence.api_version,
        )?;
        output_json(&resolved, output, capacity)
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_available() -> c_int {
    c_int::from(Meow::available())
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_reserve(
    control: *const Control,
    generation: *const c_char,
    candidate: *const c_char,
) -> c_int {
    #[derive(Deserialize)]
    struct Reservation {
        revision: String,
        candidate: scope::ScopeCandidate,
    }

    ffi(|| {
        let reservation: Reservation = serde_json::from_str(input(candidate)?)?;
        Ok(c_int::from(control_ref(control)?.reserve(
            input(generation)?,
            &reservation.revision,
            reservation.candidate,
        )?))
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_prepare_stop(
    control: *const Control,
    generation: *const c_char,
    failed_only: c_int,
) -> c_int {
    ffi(|| Ok(control_ref(control)?.prepare_stop(input(generation)?, failed_only != 0)? as c_int))
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_finish_stop(
    control: *const Control,
    generation: *const c_char,
) -> c_int {
    ffi(|| Ok(control_ref(control)?.finish_stop(input(generation)?)? as c_int))
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_begin(
    root: *const c_char,
    generation: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let root = PathBuf::from(input(root)?);
        let generation = input(generation)?;
        let mut active = active_guard();
        ensure!(active.is_none(), "VPN session already active");
        let lease = Lease::begin(&root, generation)?;
        output_json(lease.candidate(), output, capacity)?;
        let cancelled = Arc::new(AtomicBool::new(false));
        *active = Some(Arc::new(Session {
            generation: generation.into(),
            cancelled: cancelled.clone(),
            publish_ready: Mutex::new(()),
            state: Mutex::new(State {
                root,
                lease,
                core: NativeCore::new(Arc::new(Meow), cancelled),
                prepared: None,
                owners: PreparedRules::default(),
                owner_requests: OwnerRequests::default(),
            }),
        }));
        Ok(0)
    })
}

fn prepare(
    generation: &str,
    token: &str,
    capability: Option<OwnerCapability>,
) -> Result<(bool, BTreeMap<String, String>)> {
    let session = session(generation)?;
    let mut state = lock_state(&session)?;
    ensure!(
        state.lease.phase() == Phase::Starting && !session.cancelled.load(Ordering::Acquire),
        "VPN start cancelled"
    );
    ensure!(Meow::available(), "The H1 Meow C ABI is unavailable");
    let (mut yaml, fallback, ipv6, mut rules) =
        if capability.is_some_and(|value| value.authorized(Meow::owners_available())) {
            let (candidate, fallback, ipv6, rules) =
                prepare_saved_with_owners(&state.root, &state.lease.candidate().scope)?;
            (candidate, Some(fallback), ipv6, rules)
        } else {
            let (yaml, ipv6) = prepare_saved_for_core(&state.root)?;
            (yaml, None, ipv6, PreparedRules::default())
        };
    let home = state.root.join("runtime");
    let path = home.join("profile-prepared.yaml");
    atomic_write(&path, yaml.as_bytes())?;
    // The VPN Extension queues this work only after protectProcessNet resolves.
    state.core.connect(&home, token, true)?;
    if let Err(error) = state.core.validate_config(&path) {
        let Some(fallback) = fallback.filter(|fallback| *fallback != yaml) else {
            return Err(error);
        };
        yaml = fallback;
        rules = PreparedRules::default();
        atomic_write(&path, yaml.as_bytes())?;
        state.core.validate_config(&path)?;
    }
    // Provider and Geo preparation must finish before the OS installs the VPN routes.
    state.core.apply_config(&yaml)?;
    let owner_policies = rules.owner_policies.clone();
    state.prepared = Some(Prepared { ipv6, rules });
    Ok((ipv6, owner_policies))
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_prepare(generation: *const c_char, token: *const c_char) -> c_int {
    ffi(|| {
        let (ipv6, _) = prepare(input(generation)?, input(token)?, None)?;
        Ok(c_int::from(ipv6))
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_prepare_owners(
    generation: *const c_char,
    token: *const c_char,
    capability: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let capability = serde_json::from_str(input(capability)?)?;
        let (ipv6, policies) = prepare(input(generation)?, input(token)?, Some(capability))?;
        output_json(
            &serde_json::json!({"ipv6":ipv6, "ownerPolicies":policies}),
            output,
            capacity,
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_owner_available() -> c_int {
    c_int::from(Meow::owners_available())
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_rules_read(
    root: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        output_json(
            &application_rules::editor(Path::new(input(root)?))?,
            output,
            capacity,
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_rules_save(
    root: *const c_char,
    draft: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let edit: SaveRules = serde_json::from_str(input(draft)?)?;
        output_json(
            &application_rules::save(Path::new(input(root)?), edit)?,
            output,
            capacity,
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_owner_take(
    generation: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let session = session(input(generation)?)?;
        let mut state = lock_state(&session)?;
        if state.lease.phase() != Phase::Ready
            || !state.core.is_running()
            || state.owners.version.is_none()
        {
            return output_json(&Vec::<OwnerRequest>::new(), output, capacity);
        }
        let generation = CString::new(session.generation.as_str())?;
        // SAFETY: The optional ABI was qualified at prepare and is pinned. The generation
        // remains live until return, and the returned JSON belongs to its allocator.
        let raw = unsafe { peko_harmony_meow_take_owners_h2(generation.as_ptr()) };
        ensure!(!raw.is_null(), "Missing owner requests");
        let decoded = unsafe { serde_json::from_slice(CStr::from_ptr(raw).to_bytes()) };
        unsafe { peko_harmony_meow_free(raw) };
        output_json(
            &state.owner_requests.accept(decoded?, Instant::now()),
            output,
            capacity,
        )
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_owner_resolve(generation: *const c_char, reply: *const c_char) -> c_int {
    ffi(|| {
        let session = session(input(generation)?)?;
        let state = &mut *lock_state(&session)?;
        if state.lease.phase() != Phase::Ready
            || !state.core.is_running()
            || state.owners.version.is_none()
        {
            return Ok(0);
        }
        let answer: OwnerAnswer = serde_json::from_str(input(reply)?)?;
        if let Some((id, uid, bundle)) =
            state
                .owner_requests
                .resolve(answer, &state.owners.owner_policies, Instant::now())
        {
            let generation = CString::new(session.generation.as_str())?;
            let bundle = CString::new(bundle)?;
            // SAFETY: The live generation and qualified optional ABI are checked above.
            // Both terminated strings stay live until return.
            unsafe {
                peko_harmony_meow_resolve_owner_h2(generation.as_ptr(), id, uid, bundle.as_ptr())
            };
        }
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_attach(generation: *const c_char, fd: c_int) -> c_int {
    if fd < 0 {
        return -1;
    }
    // SAFETY: The N-API worker transfers the live original VpnConnection descriptor once.
    let original = unsafe { File::from_raw_fd(fd) };
    ffi(|| {
        let session = session(input(generation)?)?;
        let mut state = lock_state(&session)?;
        ensure!(
            state.lease.phase() == Phase::Starting,
            "VPN is not starting"
        );
        let prepared = state.prepared.take().context("Missing active profile")?;
        let profile_lock = if let Some(version) = &prepared.rules.version {
            let lock = lock_profile(&state.root)?;
            ensure!(
                application_rules::current(&state.root, version)?,
                "Application rules changed before VPN activation"
            );
            Some(lock)
        } else {
            None
        };
        let options = if prepared.ipv6 {
            r#"{"address":"198.18.0.1/30,fdfe:dcba:9876::1/126","dns":"0.0.0.0,::","mtu":1500}"#
        } else {
            r#"{"address":"198.18.0.1/30","dns":"0.0.0.0","mtu":1500}"#
        };
        let generation = prepared
            .rules
            .version
            .as_ref()
            .map(|_| session.generation.as_str());
        state.core.start_tun(original, fd, options, generation)?;
        let _ready = lock_publish_ready(&session);
        ensure!(
            state.core.is_running() && Meow::active(),
            "VPN stopped before activation"
        );
        state.lease.publish_ready(prepared.rules.version.clone())?;
        state.owners = prepared.rules;
        drop(profile_lock);
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_cancel(generation: *const c_char) -> c_int {
    ffi(|| {
        session(input(generation)?)?.cancel();
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_stop(generation: *const c_char) -> c_int {
    ffi(|| {
        let session = session(input(generation)?)?;
        session.cancel();
        let mut state = recover_state(&session);
        let receipt = if state.lease.phase() == Phase::Stopping {
            Ok(())
        } else {
            state.lease.publish(Phase::Stopping)
        };
        state.core.request_stop();
        state.prepared.take();
        state.owners = PreparedRules::default();
        state.owner_requests = OwnerRequests::default();
        let prepared_path = state.root.join("runtime/profile-prepared.yaml");
        let cleanup = match std::fs::remove_file(&prepared_path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| {
                format!(
                    "Failed to remove prepared VPN profile after stop: {}",
                    prepared_path.display()
                )
            }),
        };
        receipt?;
        cleanup?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_finish(generation: *const c_char, failed: c_int) -> c_int {
    ffi(|| {
        let generation = input(generation)?;
        let session = session(generation)?;
        let poisoned = session.state.is_poisoned();
        let result = {
            let mut state = recover_state(&session);
            let result = if state.lease.phase() != Phase::Stopping {
                state.lease.publish(Phase::Stopping)
            } else {
                Ok(())
            };
            state.core.stop_core();
            let final_phase = if failed == 0 && !poisoned {
                Phase::Stopped
            } else {
                Phase::Failed
            };
            result.and_then(|()| state.lease.publish(final_phase))
        };
        let mut active = active_guard();
        if active
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &session))
        {
            active.take();
        }
        result?;
        Ok(0)
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_running(generation: *const c_char) -> c_int {
    ffi(|| {
        let session = session(input(generation)?)?;
        let state = lock_state(&session)?;
        Ok(c_int::from(
            state.lease.phase() == Phase::Ready && state.core.is_running() && Meow::active(),
        ))
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_vpn_receipt(
    root: *const c_char,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    ffi(|| {
        let root = Path::new(input(root)?);
        ensure!(root.is_absolute(), "Missing application files directory");
        output_json(&receipt::read_receipt(root)?, output, capacity)
    })
}
