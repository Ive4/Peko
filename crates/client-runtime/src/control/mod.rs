//! Authenticated, local-only commands shared by GUI and CLI owners.
#[cfg(windows)]
mod background;
pub mod browser;
mod dispatch;
#[cfg(windows)]
pub use background::helper_main as background_helper_main;
mod gui;
mod mutations;
pub(crate) mod network;
mod subscriptions;
mod transport;
use crate::config::profile_extensions::{ProfileExtension, ScriptApproval, ScriptDraft};
use crate::config::rule_sets::{Binding, Format, RuleSetId, RuleSetImport};
use crate::{
    assets::GeoManifest,
    config::{Profile, Settings},
    engine::{
        PacSource, ProxyMode, ProxySelection, Scope,
        backup_remote::{BackupAuth, BackupDestination, BackupReceipt},
    },
};
#[cfg(all(test, any(windows, target_os = "macos")))]
pub(crate) use dispatch::prepare_update_handoff;
pub use gui::{GuiSession, gui_exit_requested, gui_pid, request_gui_exit};
pub use mutations::RuleChange;
use peko_client_core::application_scope::{Scope as ApplicationScope, ScopeMode};
use peko_client_core::subscription::AgeSecretKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::PathBuf;
pub use transport::{Endpoint, Remote, Server, owner_locked, serve};

pub const PROTOCOL: u32 = 3;
pub const REQUEST_LIMIT: usize = 8 * 1024 * 1024;
pub const RESPONSE_LIMIT: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Owner {
    Gui,
    Daemon,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    #[serde(default)]
    pub desktop_application_rules_document: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_capture: Option<CaptureState>,
    #[serde(default)]
    pub view_revision: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub request_diagnostics_enabled: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub request_diagnostics_unconfirmed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measurements: Vec<peko_client_core::api::MeasurementDiagnostic>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller_timeouts: Vec<crate::engine::ControllerTimeoutRecord>,
    pub settings: Settings,
    pub profiles: Vec<Profile>,
    pub geo: GeoManifest,
    pub running: bool,
    pub version: String,
    pub owner: Owner,
    pub executable: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureChange {
    pub scope: ApplicationScope,
    pub expected_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSnapshot {
    pub saved: ApplicationScope,
    pub applied: Option<ApplicationScope>,
    pub revision: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureCapability {
    pub modes: Vec<ScopeMode>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureStatus {
    Unavailable,
    Stopped,
    Protected,
    Applied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureState {
    pub snapshot: CaptureSnapshot,
    pub selected: bool,
    pub applied_revision: Option<u64>,
    pub status: CaptureStatus,
    pub capability: CaptureCapability,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLedgerEnvelope {
    pub enabled: bool,
    pub record_hosts: bool,
    pub record_apps: bool,
    pub running: bool,
    pub core_v2: bool,
    pub db_size_bytes: u64,
    pub profile_labels: std::collections::BTreeMap<String, String>,
    pub report: Option<peko_client_core::api::TrafficLedgerReport>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Poll {
    pub meta: Meta,
    pub snapshot: crate::engine::Snapshot,
}

fn default_reject_missing_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopApplicationRulesChange {
    pub profile: String,
    pub expected_source_digest: String,
    pub expected_rules_revision: String,
    pub rules: Vec<peko_client_core::desktop_application_rules::Rule>,
    #[serde(default)]
    pub default_target: peko_client_core::application_rules::Target,
    #[serde(default = "default_reject_missing_true")]
    pub default_reject_missing: bool,
    #[serde(default)]
    pub default_route_mode: peko_client_core::application_rules::RouteMode,
    #[serde(default = "default_reject_missing_true")]
    pub close_connections: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopApplicationRulesReceipt {
    pub profile: String,
    pub source_digest: String,
    pub rules_revision: String,
    pub rules: Vec<peko_client_core::desktop_application_rules::Rule>,
    #[serde(default)]
    pub default_target: peko_client_core::application_rules::Target,
    #[serde(default = "default_reject_missing_true")]
    pub default_reject_missing: bool,
    #[serde(default)]
    pub default_route_mode: peko_client_core::application_rules::RouteMode,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopApplicationRulesStatus {
    /// Install a core/client pair qualified for application routing on this OS.
    Unqualified,
    Protected,
    Disabled,
    Stopped,
    InactiveProfile,
    TunRequired,
    RuleModeRequired,
    NoRules,
    RuntimeUnconfirmed,
    Applied,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopApplicationRulesDocument {
    pub profile: String,
    pub source_digest: String,
    pub rules_revision: String,
    pub applied_rules_revision: Option<String>,
    pub rules: Vec<peko_client_core::desktop_application_rules::Rule>,
    #[serde(default)]
    pub default_target: peko_client_core::application_rules::Target,
    #[serde(default = "default_reject_missing_true")]
    pub default_reject_missing: bool,
    #[serde(default)]
    pub default_route_mode: peko_client_core::application_rules::RouteMode,
    pub targets: Vec<peko_client_core::application_rules::Target>,
    pub status: DesktopApplicationRulesStatus,
    #[serde(default)]
    pub loopback_ingress_supported: bool,
    #[serde(default)]
    pub routing_pipeline_order: peko_client_core::rule_manager::RoutingPipelineOrder,
    #[serde(default)]
    pub pinned_site_rules_count: usize,
    #[serde(default)]
    pub global_site_rules_count: usize,
    #[serde(default)]
    pub app_site_rules_count: usize,
    #[serde(default)]
    pub proxy_mode: peko_client_core::desktop_application_rules::ApplicationProxyMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "kebab-case")]
pub enum Command {
    Meta,
    RuntimeDiagnostics,
    Snapshot {
        scope: Scope,
        header: bool,
    },
    Start,
    Stop,
    Restart,
    RecoverNetwork,
    RecoverUnreachable,
    Shutdown,
    Quit,
    Settings {
        settings: Box<Settings>,
        expected: Option<Value>,
    },
    RuleOverrides {
        overrides: crate::config::RuleOverrides,
    },
    ConfigSet {
        key: String,
        value: Value,
    },
    RuleChange {
        id: String,
        change: RuleChange,
    },
    ActiveShortcut {
        id: String,
        index: usize,
        enabled: bool,
    },
    Ports {
        mixed: u16,
    },
    Import {
        name: String,
        source: String,
        id: Option<String>,
        // Older clients omit this field and may intentionally replace the source.
        #[serde(default)]
        expect_current: bool,
    },
    ImportWithAge {
        name: String,
        source: String,
        key: AgeSecretKey,
    },
    ImportWithPlugin {
        plugin_id: String,
        name: String,
        #[serde(default)]
        raw_input: Option<String>,
        #[serde(default)]
        fields: std::collections::BTreeMap<String, String>,
    },
    ProfilePluginBindingShow {
        profile_id: String,
    },
    EditProfilePlugin {
        id: String,
        name: String,
        #[serde(default)]
        raw_input: Option<String>,
        #[serde(default)]
        fields: std::collections::BTreeMap<String, String>,
        #[serde(default)]
        cleared_secrets: Vec<String>,
        #[serde(default)]
        clear_session: bool,
        #[serde(default)]
        refresh: bool,
        #[serde(default)]
        reauth: bool,
    },
    EditProfile {
        id: String,
        name: String,
        source: String,
    },
    EditProfileAge {
        id: String,
        name: String,
        source: String,
        key: Option<AgeSecretKey>,
    },
    Activate {
        id: String,
    },
    DeleteProfile {
        id: String,
    },
    ProfileExtensionShow {
        profile_id: String,
    },
    ProfileExtensionPreview {
        profile_id: String,
        draft: ProfileExtension,
        expected: u64,
    },
    ProfileExtensionApply {
        profile_id: String,
        draft: ProfileExtension,
        expected: u64,
        preview_sha256: String,
    },
    ProfileExtensionCancel {
        preview_sha256: String,
    },
    ProfileScriptFetch {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        script_id: Option<uuid::Uuid>,
    },
    ProfileScriptSave {
        draft: ScriptDraft,
    },
    ProfileScriptRead {
        approval: ScriptApproval,
    },
    BackupCreate {
        path: PathBuf,
    },
    BackupPreview {
        path: PathBuf,
        scope: crate::config::backup::RestoreScope,
    },
    BackupApply {
        ticket: uuid::Uuid,
        expected: u64,
    },
    BackupRemoteUpload {
        destination: BackupDestination,
        auth: BackupAuth,
    },
    BackupRemotePreview {
        receipt: BackupReceipt,
        scope: crate::config::backup::RestoreScope,
        auth: BackupAuth,
    },
    PacStatus,
    PacSetSource {
        source: PacSource,
        expected: u64,
    },
    PacRefresh,
    PacPreview {
        input: String,
    },
    RuleSetList,
    RuleSetImport {
        draft: RuleSetImport,
        file: Option<PathBuf>,
        expected: u64,
    },
    RuleSetRefresh {
        id: RuleSetId,
    },
    RuleSetPreview {
        id: RuleSetId,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        include_revision: bool,
    },
    RuleSetBindings {
        profile_id: String,
        bindings: Vec<Binding>,
        expected: u64,
    },
    RuleSetRemove {
        id: RuleSetId,
        expected: u64,
    },
    RuleSetImportPresets {
        keys: Vec<String>,
        format: Format,
        expected: u64,
    },
    RuleSetApplyScheme {
        scheme_id: String,
        profile_id: String,
        proxy_target: String,
        #[serde(default)]
        direct_target: Option<String>,
        #[serde(default)]
        reject_target: Option<String>,
        format: Format,
        expected: u64,
    },
    RuleSetRefreshAll,
    LoadBalancePreview {
        profile_id: String,
        group: peko_client_core::config::load_balance_groups::CrossSubLoadBalanceGroup,
    },
    LoadBalanceSave {
        profile_id: String,
        groups: Vec<peko_client_core::config::load_balance_groups::CrossSubLoadBalanceGroup>,
    },
    GroupHealth {
        group: String,
    },
    GroupHealthRetest {
        group: String,
        source: Option<String>,
        member: Option<String>,
    },
    RuleDocument {
        id: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        summary_only: bool,
    },
    SaveRules {
        id: String,
        rules: crate::rule_manager::ProfileRules,
        expected: Option<String>,
    },
    DesktopApplicationRulesDocument {
        profile: String,
    },
    ApplicationCapture {
        change: CaptureChange,
    },
    DesktopApplicationRules {
        change: DesktopApplicationRulesChange,
    },
    SetRoutingPipelineOrder {
        order: peko_client_core::rule_manager::RoutingPipelineOrder,
    },
    ListRunningProcesses,
    GlobalOverrideDocument,
    SubscriptionSource {
        request: crate::config::source_view::Request,
    },
    SaveGlobalOverride {
        change: crate::config::overrides::Change,
    },
    CheckGlobalOverride {
        change: crate::config::overrides::Change,
    },
    Select {
        group: String,
        node: String,
    },
    Mode {
        mode: String,
    },
    Proxy {
        mode: ProxyMode,
    },
    ProxySelection {
        selection: ProxySelection,
    },
    Protect {
        enabled: bool,
    },
    RequestDiagnosticsSet {
        enabled: bool,
    },
    // Older owners reject the separate tag instead of ignoring the revision.
    RequestDiagnosticsSetForView {
        enabled: bool,
        revision: u64,
    },
    ConnectionHistory {
        query: peko_client_core::api::HistoryQuery,
        // An opaque token returned with the first page, required for subsequent pages.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<String>,
    },
    ConnectionDiagnostic {
        id: String,
    },
    DnsCache {
        search: Option<String>,
        limit: u16,
    },
    TrayNodes,
    Delay {
        name: Option<String>,
        group: bool,
    },
    Close {
        id: Option<String>,
    },
    Logs {
        clear: bool,
    },
    ExportLogs,
    RecordFailure {
        message: String,
    },
    GeoUpdate,
    GeoUpdateSource {
        source: peko_client_core::geodata::GeoSource,
    },
    GeoInstall {
        path: PathBuf,
    },
    FakeIpFilterPresetSet {
        preset: peko_client_core::config::FakeIpFilterPreset,
    },
    CheckConfig,
    EffectiveConfig,
    Notify {
        title: String,
        message: String,
    },
    Autostart {
        enabled: Option<bool>,
    },
    UpdateInstall,
    UpdatePrepareTerminal,
    UpdateSelected {
        version: String,
        preview: bool,
        terminal: bool,
        #[serde(default)]
        start_after_install: bool,
    },
    UpdateCommitTerminal {
        directory: PathBuf,
    },
    DoctorRun {
        #[serde(default)]
        options: peko_client_core::doctor::DoctorOptions,
    },
    DoctorFix {
        #[serde(default)]
        options: peko_client_core::doctor::DoctorOptions,
        #[serde(default)]
        request: peko_client_core::doctor::FixRequest,
    },
    TrafficLedgerQuery {
        query: peko_client_core::api::TrafficLedgerQuery,
    },
    TrafficLedgerClear,
    BrowserInspect {
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        sub_hosts: Vec<String>,
        #[serde(default)]
        caller_app: Option<String>,
    },
    BrowserSiteRuleSet {
        match_type: peko_client_core::site_routing::SiteMatchType,
        payload: String,
        #[serde(default)]
        policy: String,
        #[serde(default)]
        target: Option<peko_client_core::application_rules::Target>,
        #[serde(default = "default_true")]
        close_connections: bool,
        #[serde(default)]
        scope: Option<peko_client_core::rule_manager::SiteRuleScope>,
        #[serde(default)]
        caller_app: Option<String>,
    },
    BrowserSiteRuleRemove {
        rule_id: String,
        #[serde(default = "default_true")]
        close_connections: bool,
    },
    BrowserSiteRuleToggle {
        rule_id: String,
        enabled: bool,
        #[serde(default = "default_true")]
        close_connections: bool,
    },
}

fn default_true() -> bool {
    true
}

/// Use the owner directly in the desktop process, or its authenticated control socket
/// when the desktop is attached to another owner.
pub async fn desktop_pac_request(
    shared: &std::sync::Arc<tokio::sync::Mutex<crate::engine::Engine>>,
    operation: Command,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        matches!(
            operation,
            Command::PacStatus
                | Command::PacSetSource { .. }
                | Command::PacRefresh
                | Command::PacPreview { .. }
        ),
        "not a PAC control operation"
    );
    desktop_json_request(shared, operation).await
}

/// Read diagnostics from the GUI owner or its already attached owner.
pub async fn desktop_diagnostics_request<T: serde::de::DeserializeOwned + Send + 'static>(
    shared: &std::sync::Arc<tokio::sync::Mutex<crate::engine::Engine>>,
    operation: Command,
) -> anyhow::Result<T> {
    anyhow::ensure!(
        matches!(
            operation,
            Command::ConnectionHistory { .. }
                | Command::ConnectionDiagnostic { .. }
                | Command::DnsCache { .. }
        ),
        "not a diagnostics read operation"
    );
    desktop_json_request(shared, operation).await
}

pub async fn desktop_profile_extension_request<T: serde::de::DeserializeOwned + Send + 'static>(
    shared: &std::sync::Arc<tokio::sync::Mutex<crate::engine::Engine>>,
    operation: Command,
) -> anyhow::Result<T> {
    anyhow::ensure!(
        matches!(
            operation,
            Command::ProfileExtensionShow { .. }
                | Command::ProfileExtensionPreview { .. }
                | Command::ProfileExtensionApply { .. }
                | Command::ProfileExtensionCancel { .. }
                | Command::ProfileScriptFetch { .. }
                | Command::ProfileScriptSave { .. }
                | Command::ProfileScriptRead { .. }
        ),
        "not a profile extension control operation"
    );
    desktop_json_request(shared, operation).await
}

async fn desktop_json_request<T: serde::de::DeserializeOwned + Send + 'static>(
    shared: &std::sync::Arc<tokio::sync::Mutex<crate::engine::Engine>>,
    operation: Command,
) -> anyhow::Result<T> {
    let remote = shared.lock().await.remote.clone();
    if let Some(remote) = remote {
        return remote.request(operation).await;
    }
    match dispatch::execute(shared, operation, Owner::Gui, None).await? {
        Payload::Json(value) => Ok(serde_json::from_value(value)?),
        _ => unreachable!("desktop control operations return JSON"),
    }
}

pub async fn desktop_load_balance_request<T: serde::de::DeserializeOwned + Send + 'static>(
    shared: &std::sync::Arc<tokio::sync::Mutex<crate::engine::Engine>>,
    operation: Command,
) -> anyhow::Result<T> {
    anyhow::ensure!(
        matches!(
            operation,
            Command::LoadBalancePreview { .. }
                | Command::LoadBalanceSave { .. }
                | Command::GroupHealth { .. }
                | Command::GroupHealthRetest { .. }
        ),
        "not a load balance control operation"
    );
    desktop_json_request(shared, operation).await
}

pub async fn desktop_backup_request(
    shared: &std::sync::Arc<tokio::sync::Mutex<crate::engine::Engine>>,
    operation: Command,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        matches!(
            operation,
            Command::BackupCreate { .. }
                | Command::BackupPreview { .. }
                | Command::BackupApply { .. }
                | Command::BackupRemoteUpload { .. }
                | Command::BackupRemotePreview { .. }
        ),
        "not a backup control operation"
    );
    let remote = shared.lock().await.remote.clone();
    if let Some(remote) = remote {
        return remote.request(operation).await;
    }
    match dispatch::execute(shared, operation, Owner::Gui, None).await? {
        Payload::Json(value) => Ok(value),
        _ => unreachable!("backup control operations return JSON"),
    }
}

pub async fn desktop_doctor_request<T: serde::de::DeserializeOwned + Send + 'static>(
    shared: &std::sync::Arc<tokio::sync::Mutex<crate::engine::Engine>>,
    operation: Command,
) -> anyhow::Result<T> {
    anyhow::ensure!(
        matches!(
            operation,
            Command::DoctorRun { .. } | Command::DoctorFix { .. }
        ),
        "not a doctor control operation"
    );
    desktop_json_request(shared, operation).await
}

pub async fn desktop_traffic_request<T: serde::de::DeserializeOwned + Send + 'static>(
    shared: &std::sync::Arc<tokio::sync::Mutex<crate::engine::Engine>>,
    operation: Command,
) -> anyhow::Result<T> {
    anyhow::ensure!(
        matches!(
            operation,
            Command::TrafficLedgerQuery { .. } | Command::TrafficLedgerClear
        ),
        "not a traffic control operation"
    );
    desktop_json_request(shared, operation).await
}

impl Command {
    pub(crate) fn check_protection(&self, settings: &Settings) -> anyhow::Result<()> {
        match self {
            Self::Settings { settings: next, .. } => {
                let mut next = (**next).clone();
                next.desktop_application_rules
                    .clone_from(&settings.desktop_application_rules);
                next.desktop_application_default_outbound
                    .clone_from(&settings.desktop_application_default_outbound);
                settings.require_settings_change(&next)
            }
            Self::ConfigSet { key, value } => {
                let next = mutations::setting(settings, key, value.clone())?;
                settings.require_settings_change(&next)
            }
            Self::Meta
            | Self::RuntimeDiagnostics
            | Self::Start
            | Self::Snapshot { .. }
            | Self::PacStatus
            | Self::PacPreview { .. }
            | Self::RuleSetList
            | Self::RuleSetPreview { .. }
            | Self::LoadBalancePreview { .. }
            | Self::GroupHealth { .. }
            | Self::GroupHealthRetest { .. }
            | Self::RuleDocument { .. }
            | Self::DesktopApplicationRulesDocument { .. }
            | Self::ListRunningProcesses
            | Self::GlobalOverrideDocument
            | Self::SubscriptionSource { .. }
            | Self::ProfilePluginBindingShow { .. }
            | Self::ProfileExtensionShow { .. }
            | Self::ProfileExtensionCancel { .. }
            | Self::ProfileScriptRead { .. }
            | Self::TrayNodes
            | Self::Delay { .. }
            | Self::RecoverUnreachable
            | Self::Logs { .. }
            | Self::ExportLogs
            | Self::RecordFailure { .. }
            | Self::CheckConfig
            | Self::EffectiveConfig
            | Self::Notify { .. }
            | Self::Autostart { enabled: None }
            | Self::Protect { enabled: false }
            | Self::DoctorRun { .. }
            | Self::DoctorFix { .. }
            | Self::TrafficLedgerQuery { .. }
            | Self::BrowserInspect { .. } => Ok(()),
            Self::Stop
            | Self::Restart
            | Self::RecoverNetwork
            | Self::Shutdown
            | Self::Quit
            | Self::RuleOverrides { .. }
            | Self::RuleChange { .. }
            | Self::ActiveShortcut { .. }
            | Self::Ports { .. }
            | Self::Import { .. }
            | Self::ImportWithAge { .. }
            | Self::ImportWithPlugin { .. }
            | Self::EditProfilePlugin { .. }
            | Self::EditProfile { .. }
            | Self::EditProfileAge { .. }
            | Self::Activate { .. }
            | Self::DeleteProfile { .. }
            | Self::ProfileExtensionPreview { .. }
            | Self::ProfileExtensionApply { .. }
            | Self::ProfileScriptFetch { .. }
            | Self::ProfileScriptSave { .. }
            | Self::BackupCreate { .. }
            | Self::BackupPreview { .. }
            | Self::BackupApply { .. }
            | Self::BackupRemoteUpload { .. }
            | Self::BackupRemotePreview { .. }
            | Self::PacSetSource { .. }
            | Self::PacRefresh
            | Self::RuleSetImport { .. }
            | Self::RuleSetRefresh { .. }
            | Self::RuleSetImportPresets { .. }
            | Self::RuleSetApplyScheme { .. }
            | Self::RuleSetRefreshAll
            | Self::RuleSetBindings { .. }
            | Self::RuleSetRemove { .. }
            | Self::LoadBalanceSave { .. }
            | Self::DesktopApplicationRules { .. }
            | Self::SetRoutingPipelineOrder { .. }
            | Self::ApplicationCapture { .. }
            | Self::SaveRules { .. }
            | Self::SaveGlobalOverride { .. }
            | Self::CheckGlobalOverride { .. }
            | Self::Select { .. }
            | Self::Mode { .. }
            | Self::Proxy { .. }
            | Self::ProxySelection { .. }
            | Self::Protect { enabled: true }
            | Self::RequestDiagnosticsSet { .. }
            | Self::RequestDiagnosticsSetForView { .. }
            | Self::ConnectionHistory { .. }
            | Self::ConnectionDiagnostic { .. }
            | Self::DnsCache { .. }
            | Self::Close { .. }
            | Self::GeoUpdate
            | Self::GeoUpdateSource { .. }
            | Self::GeoInstall { .. }
            | Self::FakeIpFilterPresetSet { .. }
            | Self::Autostart { enabled: Some(_) }
            | Self::UpdateInstall
            | Self::UpdatePrepareTerminal
            | Self::UpdateSelected { .. }
            | Self::UpdateCommitTerminal { .. }
            | Self::TrafficLedgerClear
            | Self::BrowserSiteRuleSet { .. }
            | Self::BrowserSiteRuleRemove { .. }
            | Self::BrowserSiteRuleToggle { .. } => settings.require_mutable(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Request {
    protocol: u32,
    token: String,
    operation: Command,
}
#[derive(Serialize, Deserialize)]
struct Reply<T = Value> {
    result: T,
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    geo_restore: Option<peko_client_core::geodata::Restore>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    yaml_error: Option<YamlError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    yaml_details: Option<crate::config::documents::FailureDetails>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum YamlError {
    Recovery(crate::config::documents::Recovery),
    Syntax(crate::config::documents::SyntaxLocation),
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Payload {
    Json(Value),
    Snapshot(Box<Poll>),
    RuleDocument(Box<crate::rule_manager::Document>),
    RuleShortcutStatus {
        #[serde(flatten)]
        status: crate::rule_manager::ShortcutStatus,
        #[serde(skip)]
        source_bytes: usize,
    },
}

impl From<Value> for Payload {
    fn from(value: Value) -> Self {
        Self::Json(value)
    }
}

impl Payload {
    fn shutdown_requested(&self) -> bool {
        matches!(self, Self::Json(value) if value.get("shutdown").and_then(Value::as_bool) == Some(true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn additive_command_fields_keep_legacy_wire_defaults() {
        let legacy = serde_json::json!({
            "command": "import", "name": "example", "source": "https://example.invalid/sub",
            "id": null
        });
        let parsed: Command = serde_json::from_value(legacy).unwrap();
        assert!(matches!(
            parsed,
            Command::Import {
                expect_current: false,
                ..
            }
        ));
        let mut current = serde_json::to_value(parsed).unwrap();
        current["future_field"] = serde_json::json!(true);
        assert!(matches!(
            serde_json::from_value::<Command>(current).unwrap(),
            Command::Import {
                expect_current: false,
                ..
            }
        ));
        assert!(
            serde_json::from_value::<Command>(serde_json::json!({"command": "unknown-command"}))
                .is_err()
        );
    }

    #[test]
    fn terminal_update_start_preference_defaults_to_legacy_recovery() {
        let legacy = serde_json::json!({
            "command": "update-selected", "version": "0.7.2",
            "preview": false, "terminal": true,
        });
        assert!(matches!(
            serde_json::from_value::<Command>(legacy.clone()).unwrap(),
            Command::UpdateSelected {
                start_after_install: false,
                ..
            }
        ));
        let mut current = legacy;
        current["start_after_install"] = serde_json::json!(true);
        assert!(matches!(
            serde_json::from_value::<Command>(current).unwrap(),
            Command::UpdateSelected {
                start_after_install: true,
                ..
            }
        ));
    }

    fn protected_settings() -> Settings {
        use crate::claude_check::protection::{Previous, Protection};
        let profile = uuid::Uuid::new_v4().to_string();
        Settings {
            active_profile: Some(profile.clone()),
            claude_protection: Some(std::sync::Arc::new(Protection::new(
                profile,
                "node".into(),
                Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: Default::default(),
                },
            ))),
            ..Settings::default()
        }
    }

    #[test]
    fn protection_accepts_display_patches_but_rejects_combined_network_changes() {
        let settings = protected_settings();
        for (key, value) in [
            ("theme_mode", serde_json::json!("light")),
            ("accent_color", serde_json::json!("blue")),
            ("text_scale", serde_json::json!(125)),
            ("tray_speed", serde_json::json!(true)),
            ("tray_speed_hide_icon", serde_json::json!(true)),
        ] {
            assert!(
                Command::ConfigSet {
                    key: key.into(),
                    value
                }
                .check_protection(&settings)
                .is_ok(),
                "display setting {key} must remain available"
            );
        }
        let mut next = settings.clone();
        next.text_scale = 125;
        assert!(
            Command::Settings {
                settings: Box::new(next.clone()),
                expected: None
            }
            .check_protection(&settings)
            .is_ok()
        );
        next.application_rules.insert(
            "profile".into(),
            std::sync::Arc::new(vec![peko_client_core::application_rules::Rule {
                package: "org.example.browser".into(),
                target: peko_client_core::application_rules::Target::default(),
                reject_missing: false,
                group: None,
            }]),
        );
        assert!(
            Command::Settings {
                settings: Box::new(next),
                expected: None
            }
            .check_protection(&settings)
            .is_err()
        );
    }

    #[test]
    fn protection_rejects_mutations_but_keeps_observation_and_disable_available() {
        let settings = protected_settings();
        for allowed in [
            Command::Meta,
            Command::Start,
            Command::Snapshot {
                scope: Scope::Other,
                header: false,
            },
            Command::RuleDocument {
                id: "fixture".into(),
                summary_only: false,
            },
            Command::GlobalOverrideDocument,
            Command::TrayNodes,
            Command::Delay {
                name: None,
                group: false,
            },
            Command::RecoverUnreachable,
            Command::RuntimeDiagnostics,
            Command::Logs { clear: false },
            Command::Logs { clear: true },
            Command::ExportLogs,
            Command::RecordFailure {
                message: "fixture".into(),
            },
            Command::CheckConfig,
            Command::EffectiveConfig,
            Command::Notify {
                title: "fixture".into(),
                message: "fixture".into(),
            },
            Command::Autostart { enabled: None },
            Command::Protect { enabled: false },
            Command::ConfigSet {
                key: "ipv6".into(),
                value: serde_json::json!(settings.ipv6),
            },
        ] {
            assert!(allowed.check_protection(&settings).is_ok());
        }
        for blocked in [
            Command::Stop,
            Command::Restart,
            Command::RecoverNetwork,
            Command::Shutdown,
            Command::Quit,
            Command::GeoUpdate,
            Command::GeoUpdateSource {
                source: peko_client_core::geodata::GeoSource::DustinWinLite,
            },
            Command::GeoInstall {
                path: "/tmp/geo".into(),
            },
            Command::FakeIpFilterPresetSet {
                preset: peko_client_core::config::FakeIpFilterPreset::DustinWin,
            },
            Command::UpdateInstall,
            Command::UpdatePrepareTerminal,
            Command::UpdateSelected {
                version: "0.7.1".into(),
                preview: false,
                terminal: true,
                start_after_install: true,
            },
            Command::UpdateCommitTerminal {
                directory: "/tmp/update".into(),
            },
            Command::RuleOverrides {
                overrides: crate::config::RuleOverrides::default(),
            },
            Command::SaveGlobalOverride {
                change: crate::config::overrides::Change {
                    text: "prepend-rules: []".into(),
                    enabled: true,
                    revision: "fixture".into(),
                    expected_enabled: false,
                },
            },
            Command::ConfigSet {
                key: "ipv6".into(),
                value: serde_json::json!(!settings.ipv6),
            },
            Command::RuleChange {
                id: "fixture".into(),
                change: RuleChange::Add {
                    raw: "MATCH,DIRECT".into(),
                    position: 1,
                    enabled: true,
                },
            },
            Command::ActiveShortcut {
                id: "fixture".into(),
                index: 0,
                enabled: true,
            },
            Command::Ports { mixed: 7897 },
            Command::Import {
                name: "fixture".into(),
                source: "https://example.test".into(),
                id: None,
                expect_current: false,
            },
            Command::EditProfile {
                id: "fixture".into(),
                name: "fixture".into(),
                source: "https://example.test".into(),
            },
            Command::Activate {
                id: "fixture".into(),
            },
            Command::DeleteProfile {
                id: "fixture".into(),
            },
            Command::SaveRules {
                id: "fixture".into(),
                rules: crate::rule_manager::ProfileRules::default(),
                expected: None,
            },
            Command::Settings {
                settings: Box::default(),
                expected: None,
            },
            Command::Select {
                group: "GLOBAL".into(),
                node: "DIRECT".into(),
            },
            Command::Mode {
                mode: "rule".into(),
            },
            Command::Proxy {
                mode: ProxyMode::Off,
            },
            Command::ApplicationCapture {
                change: CaptureChange {
                    scope: ApplicationScope::default(),
                    expected_revision: 1,
                },
            },
            Command::Protect { enabled: true },
            Command::Close { id: None },
            Command::Autostart {
                enabled: Some(false),
            },
            Command::RuleSetImportPresets {
                keys: vec!["ai".into()],
                format: Format::Mrs,
                expected: 0,
            },
            Command::RuleSetApplyScheme {
                scheme_id: "dustinwin-light".into(),
                profile_id: "fixture".into(),
                proxy_target: "DIRECT".into(),
                direct_target: None,
                reject_target: None,
                format: Format::Mrs,
                expected: 0,
            },
            Command::RuleSetRefreshAll,
        ] {
            assert!(
                blocked.check_protection(&settings).is_err(),
                "{blocked:?} must be rejected during protection"
            );
        }
    }

    #[tokio::test]
    async fn active_shortcut_rechecks_profile_and_inclusion_at_the_owner() {
        use crate::config::Store;
        use std::sync::Arc;
        use tokio::sync::Mutex;

        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().into()).unwrap();
        let first = uuid::Uuid::new_v4().to_string();
        let second = uuid::Uuid::new_v4().to_string();
        let path = store.profile_path(&first).unwrap();
        let plain = "proxies: []\nrules:\n  - MATCH,DIRECT\n";
        let included =
            "proxies: []\nrules:\n  - GEOSITE,category-ads-all,REJECT\n  - MATCH,DIRECT\n";
        std::fs::write(&path, plain).unwrap();
        let mut engine = crate::engine::test_support::fixture(store.clone());
        engine.profiles = [first.clone(), second.clone()]
            .into_iter()
            .map(|id| Profile {
                age_secret_key: None,
                id,
                name: "fixture".into(),
                source: "fixture.yaml".into(),
                updated: 0,
                usage: None,
                builtin: false,
            })
            .collect();
        engine.settings.active_profile = Some(first.clone());
        engine.settings.rule_profiles.insert(
            first.clone(),
            Arc::new(crate::rule_manager::ProfileRules::default()),
        );
        store.save_settings(&engine.settings).unwrap();
        let shared = Arc::new(Mutex::new(engine));
        let meta = dispatch::execute(&shared, Command::Meta, Owner::Daemon, None)
            .await
            .unwrap();
        let meta = serde_json::to_value(meta).unwrap();
        assert_eq!(
            meta["settings"]["active_profile"].as_str(),
            Some(first.as_str())
        );
        let document = dispatch::execute(
            &shared,
            Command::RuleDocument {
                id: first.clone(),
                summary_only: false,
            },
            Owner::Daemon,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(&document, Payload::RuleDocument(_)));
        let bytes = serde_json::to_vec(&Reply {
            result: document,
            error: None,
            geo_restore: None,
            yaml_error: None,
            yaml_details: None,
        })
        .unwrap();
        let reply: Reply<crate::rule_manager::Document> = serde_json::from_slice(&bytes).unwrap();
        assert!(reply.error.is_none());
        let expected = crate::rule_manager::Document::from_raw(&first, false, plain).unwrap();
        assert_eq!(
            serde_json::to_value(reply.result).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
        let summary = dispatch::execute(
            &shared,
            Command::RuleDocument {
                id: first.clone(),
                summary_only: true,
            },
            Owner::Daemon,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            serde_json::to_value(summary).unwrap(),
            serde_json::json!({"profile_id": first, "builtin": false, "included": expected.included})
        );
        let updated = format!(
            "proxies: []\nrules:\n  - '{}'\n",
            peko_client_core::config::SUBSCRIPTION_RULES[0]
        );
        std::fs::write(&path, &updated).unwrap();
        let summary = dispatch::execute(
            &shared,
            Command::RuleDocument {
                id: first.clone(),
                summary_only: true,
            },
            Owner::Daemon,
            None,
        )
        .await
        .unwrap();
        assert_eq!(serde_json::to_value(summary).unwrap()["included"][0], true);
        std::fs::write(&path, plain).unwrap();

        {
            let mut engine = shared.lock().await;
            engine.settings.active_profile = Some(second);
            store.save_settings(&engine.settings).unwrap();
        }
        let saved = std::fs::read(store.root.join("settings.json")).unwrap();
        let command = || Command::ActiveShortcut {
            id: first.clone(),
            index: 0,
            enabled: true,
        };
        let error = dispatch::execute(&shared, command(), Owner::Daemon, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("当前订阅已变化"), "{error:#}");
        assert_eq!(
            std::fs::read(store.root.join("settings.json")).unwrap(),
            saved
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), plain);

        {
            let mut engine = shared.lock().await;
            engine.settings.active_profile = Some(first.clone());
            store.save_settings(&engine.settings).unwrap();
        }
        std::fs::write(&path, included).unwrap();
        let saved = std::fs::read(store.root.join("settings.json")).unwrap();
        let error = dispatch::execute(&shared, command(), Owner::Daemon, None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("订阅已包含此规则"), "{error:#}");
        assert_eq!(
            std::fs::read(store.root.join("settings.json")).unwrap(),
            saved
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), included);
        let error = dispatch::execute(
            &shared,
            Command::ActiveShortcut {
                id: first,
                index: 5,
                enabled: true,
            },
            Owner::Daemon,
            None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("未知快捷规则"), "{error:#}");
        assert_eq!(
            std::fs::read(store.root.join("settings.json")).unwrap(),
            saved
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), included);
    }

    #[tokio::test]
    async fn doctor_commands_roundtrip_and_dispatch_without_mutating_dry_run() {
        use peko_client_core::claude_check::protection::{Previous, Protection};
        use peko_client_core::config::Language;
        use peko_client_core::doctor::{
            Category, DoctorOptions, DoctorReport, FixReport, FixRequest,
        };
        use std::sync::Arc;
        use tokio::sync::Mutex;

        let run_cmd = Command::DoctorRun {
            options: DoctorOptions {
                online: false,
                categories: Some(vec![Category::Storage]),
                language: Language::English,
                all_users: false,
            },
        };
        let encoded_run = serde_json::to_value(&run_cmd).unwrap();
        let decoded_run: Command = serde_json::from_value(encoded_run).unwrap();
        assert!(matches!(decoded_run, Command::DoctorRun { .. }));

        let fix_cmd = Command::DoctorFix {
            options: DoctorOptions {
                online: false,
                categories: Some(vec![Category::Runtime]),
                language: Language::English,
                all_users: false,
            },
            request: FixRequest {
                fix_ids: vec!["runtime.clean_stale_endpoint".into()],
                dry_run: true,
                allow_privileged: false,
            },
        };
        let encoded_fix = serde_json::to_value(&fix_cmd).unwrap();
        let decoded_fix: Command = serde_json::from_value(encoded_fix).unwrap();
        assert!(matches!(decoded_fix, Command::DoctorFix { .. }));

        let directory = tempfile::tempdir().unwrap();
        let store = crate::config::Store::at(directory.path().into()).unwrap();
        let mut engine = crate::engine::test_support::fixture(store.clone());
        let profile_id = uuid::Uuid::new_v4().to_string();
        engine.settings.active_profile = Some(profile_id.clone());
        engine.settings.claude_protection = Some(Arc::new(Protection::new(
            profile_id,
            "node".into(),
            Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
        assert!(decoded_run.check_protection(&engine.settings).is_ok());
        assert!(decoded_fix.check_protection(&engine.settings).is_ok());

        let stale = store.root.join("control.json");
        std::fs::write(&stale, b"{invalid").unwrap();
        let shared = Arc::new(Mutex::new(engine));

        let report: DoctorReport = desktop_doctor_request(&shared, decoded_run).await.unwrap();
        assert_eq!(report.schema, peko_client_core::doctor::SCHEMA);

        let dry: FixReport = desktop_doctor_request(&shared, decoded_fix).await.unwrap();
        assert!(dry.dry_run);
        assert!(stale.exists());
    }

    #[tokio::test]
    async fn traffic_commands_respect_protection_and_query_or_clear_offline() {
        use peko_client_core::api::{TrafficGroupBy, TrafficLedgerQuery};
        use peko_client_core::claude_check::protection::{Previous, Protection};
        use std::sync::Arc;
        use tokio::sync::Mutex;

        let directory = tempfile::tempdir().unwrap();
        let store = crate::config::Store::at(directory.path().into()).unwrap();
        let mut engine = crate::engine::test_support::fixture(store.clone());
        let db_dir = engine.traffic_db_dir();
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::write(db_dir.join("traffic.db"), b"sqlite-fixture").unwrap();
        let profile_id = uuid::Uuid::new_v4().to_string();
        engine.settings.active_profile = Some(profile_id.clone());
        engine.settings.claude_protection = Some(Arc::new(Protection::new(
            profile_id,
            "node".into(),
            Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));

        let query_cmd = Command::TrafficLedgerQuery {
            query: TrafficLedgerQuery {
                group_by: vec![
                    TrafficGroupBy::App,
                    TrafficGroupBy::Group,
                    TrafficGroupBy::Policy,
                ],
                ..TrafficLedgerQuery::default()
            },
        };
        let clear_cmd = Command::TrafficLedgerClear;
        assert!(query_cmd.check_protection(&engine.settings).is_ok());
        assert!(clear_cmd.check_protection(&engine.settings).is_err());

        let shared = Arc::new(Mutex::new(engine));
        let env: TrafficLedgerEnvelope = desktop_traffic_request(&shared, query_cmd).await.unwrap();
        assert!(!env.enabled);
        assert_eq!(env.db_size_bytes, 14);
        assert!(env.report.is_none());

        assert!(
            desktop_traffic_request::<Value>(&shared, clear_cmd.clone())
                .await
                .is_err()
        );
        {
            shared.lock().await.settings.claude_protection = None;
        }
        let cleared: Value = desktop_traffic_request(&shared, clear_cmd).await.unwrap();
        assert_eq!(cleared["cleared"], Value::Bool(true));
        assert!(!db_dir.join("traffic.db").exists());
    }

    #[test]
    fn route_c_protocol_extensions_preserve_legacy_wire_compatibility() {
        use peko_client_core::claude_check::protection::{Previous, Protection};
        use peko_client_core::rule_manager::{RoutingPipelineOrder, SiteRuleScope};
        use std::sync::Arc;

        let legacy_change: DesktopApplicationRulesChange =
            serde_json::from_value(serde_json::json!({
                "profile": "fixture",
                "expected_source_digest": "src",
                "expected_rules_revision": "rev",
                "rules": []
            }))
            .unwrap();
        assert!(legacy_change.close_connections);

        let legacy_doc: DesktopApplicationRulesDocument =
            serde_json::from_value(serde_json::json!({
                "profile": "fixture",
                "source_digest": "src",
                "rules_revision": "rev",
                "applied_rules_revision": null,
                "rules": [],
                "targets": [],
                "status": "applied"
            }))
            .unwrap();
        assert!(!legacy_doc.loopback_ingress_supported);
        assert_eq!(
            legacy_doc.routing_pipeline_order,
            RoutingPipelineOrder::Default
        );
        assert_eq!(legacy_doc.pinned_site_rules_count, 0);
        assert_eq!(legacy_doc.global_site_rules_count, 0);
        assert_eq!(legacy_doc.app_site_rules_count, 0);

        let legacy_inspect: Command = serde_json::from_value(serde_json::json!({
            "command": "browser-inspect",
            "host": "example.com"
        }))
        .unwrap();
        assert!(matches!(
            legacy_inspect,
            Command::BrowserInspect {
                caller_app: None,
                ..
            }
        ));

        let legacy_set_site: Command = serde_json::from_value(serde_json::json!({
            "command": "browser-site-rule-set",
            "match_type": "domain-suffix",
            "payload": "example.com",
            "policy": "DIRECT"
        }))
        .unwrap();
        assert!(matches!(
            legacy_set_site,
            Command::BrowserSiteRuleSet {
                scope: None,
                caller_app: None,
                ..
            }
        ));

        let pipeline_cmd = Command::SetRoutingPipelineOrder {
            order: RoutingPipelineOrder::AppDefaultBeforeGlobalSite,
        };
        let encoded = serde_json::to_value(&pipeline_cmd).unwrap();
        let decoded: Command = serde_json::from_value(encoded).unwrap();
        assert!(matches!(
            decoded,
            Command::SetRoutingPipelineOrder {
                order: RoutingPipelineOrder::AppDefaultBeforeGlobalSite
            }
        ));

        let protected = Settings {
            active_profile: Some("fixture".into()),
            claude_protection: Some(Arc::new(Protection::new(
                "fixture".into(),
                "node".into(),
                Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: Default::default(),
                },
            ))),
            ..Default::default()
        };
        assert!(decoded.check_protection(&protected).is_err());

        let scoped_cmd = Command::BrowserSiteRuleSet {
            match_type: peko_client_core::site_routing::SiteMatchType::DomainSuffix,
            payload: "example.com".into(),
            policy: "DIRECT".into(),
            target: None,
            close_connections: true,
            scope: Some(SiteRuleScope::App {
                app: "Google Chrome".into(),
            }),
            caller_app: Some("Google Chrome".into()),
        };
        let roundtrip: Command =
            serde_json::from_value(serde_json::to_value(&scoped_cmd).unwrap()).unwrap();
        assert!(matches!(
            roundtrip,
            Command::BrowserSiteRuleSet {
                scope: Some(SiteRuleScope::App { .. }),
                caller_app: Some(_),
                ..
            }
        ));
    }
}
