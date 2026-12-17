//! Shared client logic. Desktop windows live in apps/desktop; native services live in client-runtime.
#[path = "rules/active_route.rs"]
pub mod active_route;
#[path = "controller/mod.rs"]
pub mod api;
pub mod application_rules;
pub mod application_scope;
pub mod capture_wire;
#[path = "detection/claude/mod.rs"]
pub mod claude_check;
pub mod config;
pub mod connection;
#[path = "model/countries.rs"]
pub mod countries;
pub mod desktop_application_rules;
mod dns;
pub mod doctor;
pub mod download;
pub mod error_message;
#[path = "storage/hash.rs"]
pub mod file_hash;
pub mod geodata;
pub mod import_plugins;
#[path = "detection/ip/mod.rs"]
pub mod ip_check;
#[path = "detection/ip/report.rs"]
pub mod ip_report;
#[path = "storage/legacy_selections.rs"]
pub mod legacy_selections;
pub mod plugins;
pub mod messages {
    use crate::config::Language;
    include!(concat!(env!("OUT_DIR"), "/messages.rs"));
}
pub mod model;
#[path = "subscription/routes.rs"]
pub mod network;
#[path = "detection/tools/mod.rs"]
pub mod network_tools;
#[path = "detection/overview.rs"]
pub mod overview;
pub mod pac_rules;
#[path = "detection/probe.rs"]
pub mod probe;
#[path = "storage/transaction.rs"]
pub mod profile_transaction;
pub mod protection;
#[path = "connection/order.rs"]
pub mod proxy_order;
#[path = "detection/regions/mod.rs"]
mod region_check;
#[path = "rules/mod.rs"]
pub mod rule_manager;
pub mod runtime;
#[path = "rules/site.rs"]
pub mod site_routing;
pub mod subscription;
pub mod support;
pub mod update;

pub const WINDOW_TITLE: &str = "Peko";

pub const VERSION: &str = env!("PEKO_BUILD_VERSION");
pub const MEOW_VERSION: &str = env!("PEKO_MEOW_VERSION");
