//! Desktop runtime and native integrations, using the shared client business library.
pub(crate) use peko_client_core::file_hash;
pub(crate) use peko_client_core::profile_transaction;
pub use peko_client_core::{
    active_route, api, config, connection, ip_check, ip_report, network_tools, overview, probe,
    proxy_order, rule_manager, site_routing,
};
#[path = "engine/assets.rs"]
pub mod assets;
#[path = "diagnostics/claude/mod.rs"]
pub mod claude_check;
pub mod doctor;
pub mod engine;
#[path = "engine/profile_script_worker.rs"]
pub mod profile_script_worker;
mod messages {
    use crate::config::Language;
    include!(concat!(env!("OUT_DIR"), "/messages.rs"));
}
#[path = "engine/network.rs"]
mod network;
pub mod platform;
#[path = "engine/proxy.rs"]
mod proxy;
#[path = "engine/subscription.rs"]
mod subscription;
pub mod update;

pub const VERSION: &str = peko_client_core::VERSION;
pub const MEOW_VERSION: &str = peko_client_core::MEOW_VERSION;
pub mod control;
pub mod tray_model;
