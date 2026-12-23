use crate::{
    app_actions::handle_app_action,
    import_plugins::handle_plugin_action,
    profile::{import_file, saved_profile},
};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::{CStr, CString},
    fs::File,
    os::{
        fd::FromRawFd,
        raw::{c_char, c_int},
    },
    path::Path,
};

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_import_profile(root: *const c_char, fd: c_int) -> c_int {
    // SAFETY: The N-API worker transfers a live, owned duplicate exactly once.
    let source = unsafe { File::from_raw_fd(fd) };
    run_profile_operation(root, |root| {
        import_file(root, source)?;
        Ok(true)
    })
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_saved_profile(root: *const c_char) -> c_int {
    run_profile_operation(root, saved_profile)
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_plugin_action(
    root: *const c_char,
    request_json: *const c_char,
) -> *mut c_char {
    let json = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ensure!(
            !root.is_null() && !request_json.is_null(),
            "Missing plugin action parameters"
        );
        // SAFETY: The N-API worker keeps the checked, NUL-terminated path alive for this call.
        let root = Path::new(unsafe { CStr::from_ptr(root) }.to_str()?);
        ensure!(
            root.is_absolute(),
            "Expected an absolute application files directory"
        );
        // SAFETY: The N-API worker keeps the checked, NUL-terminated UTF-8 JSON alive for this call.
        let request = unsafe { CStr::from_ptr(request_json) }.to_str()?;
        Ok::<String, anyhow::Error>(handle_plugin_action(root, request))
    })) {
        Ok(Ok(payload)) => payload,
        Ok(Err(error)) => serde_json::json!({
            "ok": false,
            "reauth_required": false,
            "error": format!("{error:#}"),
        })
        .to_string(),
        Err(_) => {
            r#"{"ok":false,"reauth_required":false,"error":"Plugin action panicked"}"#.to_owned()
        }
    };
    let sanitized = json.replace('\0', "");
    match CString::new(sanitized) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => {
            CString::new(r#"{"ok":false,"reauth_required":false,"error":"Serialization failed"}"#)
                .expect("static ASCII error payload has no interior NUL")
                .into_raw()
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_app_action(
    root: *const c_char,
    request_json: *const c_char,
) -> *mut c_char {
    let json = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ensure!(
            !root.is_null() && !request_json.is_null(),
            "Missing app action parameters"
        );
        // SAFETY: The N-API worker keeps the checked, NUL-terminated path alive for this call.
        let root = Path::new(unsafe { CStr::from_ptr(root) }.to_str()?);
        ensure!(
            root.is_absolute(),
            "Expected an absolute application files directory"
        );
        // SAFETY: The N-API worker keeps the checked, NUL-terminated UTF-8 JSON alive for this call.
        let request = unsafe { CStr::from_ptr(request_json) }.to_str()?;
        Ok::<String, anyhow::Error>(handle_app_action(root, request))
    })) {
        Ok(Ok(payload)) => payload,
        Ok(Err(error)) => serde_json::json!({
            "ok": false,
            "error": format!("{error:#}"),
        })
        .to_string(),
        Err(_) => r#"{"ok":false,"error":"App action panicked"}"#.to_owned(),
    };
    let sanitized = json.replace('\0', "");
    match CString::new(sanitized) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => CString::new(r#"{"ok":false,"error":"Serialization failed"}"#)
            .expect("static ASCII error payload has no interior NUL")
            .into_raw(),
    }
}

#[unsafe(no_mangle)]
extern "C" fn peko_harmony_string_free(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    // SAFETY: `ptr` came from `CString::into_raw` in `peko_harmony_plugin_action` or
    // `peko_harmony_app_action` and is freed once.
    let _ = unsafe { CString::from_raw(ptr) };
}

fn run_profile_operation(
    root: *const c_char,
    operation: impl FnOnce(&Path) -> Result<bool>,
) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        ensure!(!root.is_null(), "Missing application files directory");
        // SAFETY: The N-API worker keeps the checked, NUL-terminated path alive for this call.
        let root = Path::new(unsafe { CStr::from_ptr(root) }.to_str()?);
        ensure!(
            root.is_absolute(),
            "Expected an absolute application files directory"
        );
        operation(root).context("Unable to load the private profile")
    })) {
        Ok(Ok(result)) => c_int::from(result),
        _ => -1,
    }
}
