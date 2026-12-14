#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod application;
#[allow(
    dead_code,
    reason = "The generated host catalog includes platform-specific messages"
)]
mod messages {
    use peko::config::Language;
    include!(concat!(env!("OUT_DIR"), "/messages.rs"));
}

fn main() -> anyhow::Result<()> {
    if let Some(result) = peko_client_runtime::profile_script_worker::helper_main() {
        return result;
    }
    application::run()
}
