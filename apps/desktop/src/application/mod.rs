//! Application state and effects, independent of a GUI framework.
mod backup;
mod browser_extension;
mod commands;
mod connection_lookup;
mod desktop_application_capture;
mod desktop_application_rules;
mod doctor;
mod runtime;
use commands::{Action, Reply, execute};
mod bindings;
mod bootstrap;
mod claude;
mod format;
mod import_plugins;
mod intents;
mod interaction;
mod load_balance;
mod logs;
#[cfg(any(target_os = "macos", all(unix, test)))]
#[path = "../platform/macos/cli_path.rs"]
mod mac_cli_path;
#[cfg(target_os = "macos")]
#[path = "../platform/macos/desktop.rs"]
mod mac_desktop;
mod network_watch;
mod notice;
mod overview;
mod pac_settings;
mod plugins;
mod presentation;
mod profile_extension;
mod request_diagnostics;
mod rule_library;
mod rules;
mod startup;
mod support;
mod traffic;
#[cfg(test)]
mod ui_testing;
#[cfg(test)]
mod ui_tests;
mod window_state;
use crate::messages;
use claude as claude_view;
use desktop_application_capture as application_capture_view;
use desktop_application_rules as application_rules_view;
use futures_util::future::{AbortHandle, Abortable};
use interaction as desktop_view;
use peko::{
    config::{
        AccentColor, Language, LanguagePreference, Profile, Settings, Store, ThemeMode,
        backup::RestoreScope, parse_fake_ip_exclusions,
    },
    connection::{self, Field as ConnectionField, Sort as ConnectionSort},
    engine::{CoreRecoveryStatus, Engine, ProxyMode, Scope, Snapshot},
    ip_check,
    ip_report::{self, CategoryFilter, RegionFilter, ResultSlot, Status, StatusFilter},
    network_tools, platform,
    proxy_order::{self, NodeSort},
    rule_manager::{self, ProfileRules},
    tray, update,
};
use peko_client_core::messages as shared_messages;
use peko_client_core::model::contains_query;
use rules as rules_view;
use runtime as desktop_runtime;
use runtime::Task;
use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;
const DEFAULT_WINDOW_SIZE: desktop_runtime::Size = desktop_runtime::Size::new(950.0, 700.0);
const MIN_WINDOW_SIZE: desktop_runtime::Size = desktop_runtime::Size::new(800.0, 450.0);
pub(crate) use bootstrap::run;
fn tray_unavailable(error: &str) -> String {
    if cfg!(target_os = "macos") {
        messages::startup_menu_bar_unavailable(Language::SimplifiedChinese, error)
    } else {
        format!("托盘不可用：{error}；关闭窗口将退出。")
    }
}

fn english_desktop_notice(message: &str) -> Option<String> {
    fn tray_detail(detail: &str) -> &str {
        match detail {
            "当前桌面没有可用托盘宿主" => "No system tray host is available",
            _ => detail,
        }
    }
    if let Some(status) = message
        .strip_prefix("界面进程已退出（")
        .and_then(|tail| tail.strip_suffix("），可从托盘或 Dock 重新打开；后台代理仍在运行。"))
    {
        return Some(format!(
            "The window process exited ({status}). Reopen it from the tray or Dock; the background proxy is still running."
        ));
    }
    if let Some(detail) = message
        .strip_prefix("托盘不可用：")
        .and_then(|tail| tail.strip_suffix("；关闭窗口将退出。"))
    {
        return Some(format!(
            "System tray unavailable: {}. Closing the window will exit the app.",
            tray_detail(detail)
        ));
    }
    match message {
        "界面与后台版本不一致，请重新安装完整客户端。" => {
            return Some(
                "The window and background service versions do not match. Reinstall the full client."
                    .into(),
            );
        }
        "界面进程已退出" => return Some("The window process exited".into()),
        "没有可用的界面窗口" => return Some("No window is available".into()),
        "配置不存在" => return Some("Configuration not found".into()),
        "请先开启 DNS 覆盖，再启用 Fake-IP" => {
            return Some("Enable DNS override before enabling Fake-IP".into());
        }
        "已打开系统通知设置，请允许 Peko 发送通知。" => {
            return Some("Notification settings opened; allow Peko to send notifications.".into());
        }
        "端口必须为 1–65535 的整数" => {
            return Some("Port must be an integer from 1 to 65535".into());
        }
        "请输入 0–10080 分钟，0 表示关闭自动检查更新" => {
            return Some("Enter 0–10080 minutes; 0 disables automatic update checks".into());
        }
        "请输入 0–10080 分钟，0 表示关闭订阅自动更新" => {
            return Some("Enter 0–10080 minutes; 0 disables automatic subscription updates".into());
        }
        "请输入 0–43200 分钟，0 表示关闭 Geo 自动更新" => {
            return Some("Enter 0–43200 minutes; 0 disables automatic Geo data updates".into());
        }
        "请输入 0–43200 分钟，0 表示关闭 PAC 自动更新" => {
            return Some("Enter 0–43200 minutes; 0 disables automatic PAC updates".into());
        }
        "WebDAV 备份地址需要有效的 HTTPS URL，且不能包含用户名或密码" => {
            return Some(
                "Enter a valid HTTPS WebDAV backup URL without embedded credentials".into(),
            );
        }
        "请输入 0–1440 分钟，0 表示关闭定时测速" => {
            return Some("Enter 0–1440 minutes; 0 disables scheduled speed tests".into());
        }
        "请输入要排除的域名" => return Some("Enter a domain to exclude".into()),
        "内核已退出，请查看日志或重试启动。" => {
            return Some("The core exited; check the logs or try starting it again.".into());
        }
        "该订阅已被另一客户端删除，未保存的规则草稿仍保留在当前页面。" =>
        {
            return Some(
                "Another client deleted this subscription. The unsaved rule draft remains on this page.".into(),
            );
        }
        "剪贴板为空或内容超过 64 KiB；请复制采样 JSON。" => {
            return Some("Clipboard is empty or exceeds 64 KiB; copy the sampling JSON.".into());
        }
        "剪贴板不是有效的检测 JSON" => {
            return Some("Clipboard does not contain valid check JSON".into());
        }
        "浏览器采样格式无效" => return Some("Invalid browser sample".into()),
        "检测报告格式无效" => return Some("Invalid check report".into()),
        "请导入浏览器采样或 Code 终端报告" => {
            return Some("Import a browser sample or Code terminal report".into());
        }
        _ => {}
    }
    let (summary, detail) = message.split_once('：')?;
    let (label, detail) = match summary {
        "无法打开 Release 页面" => ("Could not open the release page", detail.into()),
        "无法保存窗口状态" => (
            "Could not save window state",
            peko_client_core::error_message::localize(detail, Language::English),
        ),
        "退出失败" => ("Exit failed", detail.into()),
        "读取上次安装结果失败" => (
            "Could not read the previous installation result",
            detail.into(),
        ),
        "无法保存安装失败确认" => {
            let reason = detail
                .strip_suffix("；请稍后重试关闭提示。")
                .unwrap_or(detail);
            return Some(format!(
                "Could not acknowledge the installation failure: {reason}. Try closing this notice again later."
            ));
        }
        "界面启动失败，可从托盘重试" => (
            "Could not launch the window. Retry from the tray",
            detail.into(),
        ),
        "界面错误" => ("Window error", english_window_error(detail)),
        "菜单栏图标不可用" => ("Menu bar icon unavailable", tray_detail(detail).into()),
        "初始化失败" => (
            "Initialization failed",
            peko_client_core::error_message::localize(detail, Language::English),
        ),
        "系统通知失败" | "通知权限检查失败" | "通知设置打开失败" => (
            match summary {
                "系统通知失败" => "System notification failed",
                "通知权限检查失败" => "Notification permission check failed",
                _ => "Could not open notification settings",
            },
            platform::notification::localize_error(detail, Language::English),
        ),
        "诊断已导出" => ("Diagnostics exported", detail.into()),
        "诊断采集或导出失败" => ("Failed to collect or export diagnostics", detail.into()),
        "无法打开问题反馈页面" => ("Failed to open the issue page", detail.into()),
        "节点复测失败" => ("Node recheck failed", detail.into()),
        "无法自动打开浏览器" => ("Could not open the browser", detail.into()),
        "报告已导出" => ("Report exported", detail.into()),
        _ => return None,
    };
    Some(format!("{label}: {detail}"))
}

fn english_window_error(message: &str) -> Cow<'_, str> {
    if message == "重复的界面初始化消息" {
        return Cow::Borrowed("Duplicate window initialization message");
    }
    for (prefix, label) in [
        ("界面操作数据过大：", "Window action data is too large"),
        ("无法显示窗口：", "Could not show the window"),
        ("无法唤醒窗口：", "Could not raise the window"),
    ] {
        if let Some(detail) = message.strip_prefix(prefix) {
            return format!("{label}: {detail}").into();
        }
    }
    Cow::Borrowed(message)
}

fn test_notification_text(language: Language) -> &'static str {
    messages::test_notification(language)
}

fn update_restart() -> bool {
    std::env::args_os().any(|arg| arg == "--update-result")
}

fn background_start() -> bool {
    std::env::args_os().any(|arg| arg == "--background")
}
fn startup_store() -> anyhow::Result<Store> {
    Store::discover()
}

const PAGE_SIZE: usize = 60;
const MAX_GROUP_DELAYS: usize = 4;
const MAX_NODE_DELAYS: usize = 12;
const GROUP_PAGE_SIZE: usize = 8;
const GROUP_SEARCH_EXPANSION_LIMIT: usize = 4;

fn last_page_offset(total: usize) -> usize {
    total.saturating_sub(1) / PAGE_SIZE * PAGE_SIZE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    Proxies,
    Profiles,
    Connections,
    Rules,
    Logs,
    Tests,
    Websites,
    Claude,
    Settings,
    ApplicationProxy,
    Doctor,
    Traffic,
    Plugins,
}

impl Page {
    const ALL: [Self; 14] = [
        Self::Home,
        Self::Proxies,
        Self::Profiles,
        Self::Connections,
        Self::Rules,
        Self::Logs,
        Self::Tests,
        Self::Websites,
        Self::Claude,
        Self::Settings,
        Self::ApplicationProxy,
        Self::Doctor,
        Self::Traffic,
        Self::Plugins,
    ];
    fn scope(self) -> Scope {
        match self {
            Self::Home => Scope::Home,
            Self::Proxies | Self::ApplicationProxy => Scope::Proxies,
            Self::Connections => Scope::Connections,
            Self::Rules => Scope::Rules,
            Self::Logs => Scope::Logs,
            Self::Claude => Scope::Claude,
            Self::Traffic => Scope::Traffic,
            _ => Scope::Other,
        }
    }
}

#[derive(Clone)]
struct CoreHandle(Arc<Mutex<Engine>>);
impl std::fmt::Debug for CoreHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CoreHandle")
    }
}

// The message can be cloned; only one receiver may consume the owned installer.
type DownloadResult = Arc<std::sync::Mutex<Option<Result<update::Downloaded, String>>>>;

#[derive(Debug, Clone)]
enum Message {
    Key(desktop_runtime::keyboard::Event),
    SystemTheme(desktop_runtime::theme::Mode),
    Appearance(ThemeMode),
    TextScale(u16),
    HardwareAcceleration(bool),
    TraySpeed(bool),
    TraySpeedHideIcon(bool),
    Confirm,
    Noop,
    ProfileExtensionReply(uuid::Uuid, profile_extension::Reply),
    LoadBalanceReply(Box<load_balance::LbReply>),
    CancelConfirm,
    ConnectionDetail(String),
    CloseConnectionDetail,
    LogLevel(Option<logs::Level>),
    LogDetail(String),
    CloseLogDetail,
    ConnectionResolved(u64, Result<String, String>),
    ConnectionDiagnosticLoaded(u64, Option<peko::api::ConnectionDiagnostic>),
    ConnectionRecordsLoaded(u64, Result<request_diagnostics::Contents, String>),
    Copy(String),
    ExportLogs,
    ExportCancelled,
    LogsExported(Result<String, String>),
    ExportDiagnostics(String),
    ReportIssue(String),
    DiagnosticsExported(Result<(String, Option<String>), String>),
    IssueOpened(Result<(), String>),
    EditProfile(String),
    EditName(String),
    EditSource(String),
    EditAgeKey(String),
    ClearAgeKey(bool),
    SaveProfileEdit,
    CloseProfileEdit,
    ImportProfile,
    ImportDialog(bool),
    AccentDialog(bool),
    PickFile(bool),
    PickTheme,
    PickBackup(bool),
    FilePicked(
        desktop_view::Picker,
        Result<Option<std::path::PathBuf>, String>,
    ),
    BackupDone(backup::Reply),
    ThemeInstalled(Result<String, String>),
    ApplicationRules(application_rules_view::Event),
    ApplicationRulesLoaded(u64, application_rules_view::ReadResult),
    ApplicationRulesOverridePrependCount(u64, usize),
    RunningProcessesLoaded(u64, Result<Vec<peko::engine::RunningProcess>, String>),
    ConnectionRouteApp(String),
    ProxySubFilter(String),
    ApplicationRulesSaved(u64, application_rules_view::SaveResult),
    ApplicationCapture(application_capture_view::Event),
    ApplicationCaptureLoaded(u64, application_capture_view::ReadResult),
    ApplicationCaptureSaved(u64, application_capture_view::SaveResult),
    Claude(claude_view::Event),
    RestartCore,
    CoreReady(Result<CoreHandle, String>),
    #[cfg(target_os = "linux")]
    StartupEnvironment(serde_json::Value),
    DismissNotice,
    NoticeExpired(u64),
    UnreachableRecovered(u64, Result<Option<String>, String>),
    SystemNotification,
    NotificationFinished(Result<(), String>),
    NotificationPrepared(Result<platform::notification::Preparation, String>),
    NotificationPermissionDenied,
    NotificationSettingsOpened(Result<(), String>),
    Navigate(Page),
    Query(String),
    NodeSort(NodeSort),
    GroupPagination(bool),
    ProfilePagination(bool),
    ConnectionSort(ConnectionField),
    SiteCategory(CategoryFilter),
    SiteStatus(StatusFilter),
    SiteRegion(RegionFilter),
    SiteDetail(usize),
    SiteSummaryFilter(CategoryFilter, StatusFilter),
    SiteResetFilters,
    SiteReport,
    SiteRetest,
    ListPage(usize),
    ProfileName(String),
    ProfileSource(String),
    ProfileAgeKey(String),
    MixedPort(String),
    SavePorts,
    Rules(rules_view::Event),
    WindowWidth(String),
    WindowHeight(String),
    ResetWindowSize,
    ApplyWindowSize(u64, desktop_runtime::Size),
    ResizeWindow(
        u64,
        desktop_runtime::Size,
        Option<desktop_runtime::window::Id>,
    ),
    VerifyWindowSize(u64, desktop_runtime::Size, desktop_runtime::window::Id, u8),
    RetryWindowSize(u64, desktop_runtime::Size, desktop_runtime::window::Id, u8),
    WindowSizeConfirmed(
        u64,
        desktop_runtime::Size,
        desktop_runtime::window::Id,
        u8,
        desktop_runtime::Size,
        bool,
        Option<bool>,
    ),
    #[cfg(target_os = "linux")]
    WindowCreated(desktop_runtime::window::Id),
    ReadWindowSize(Option<desktop_runtime::window::Id>),
    WindowSize(desktop_runtime::Size),
    CaptureWindowState(u64, desktop_runtime::window::Id),
    WindowStateCaptured(u64, desktop_runtime::Size, bool, Option<bool>),
    WindowStateSaved(Result<(), String>),
    TestUrl(String),
    Action(Action),
    Finished(Box<Reply>),
    SubscriptionFinished(Box<SubscriptionReply>),
    ResolveSubscriptionConflict(peko_client_core::config::SubscriptionGroupConflictPolicy),
    UpdateGeo,
    GeoFinished(Result<(), (String, bool)>),
    SetGeoSource(peko_client_core::geodata::GeoSource),
    GeoSourceFinished(Result<(), String>),
    CheckUpdate,
    UpdateChecked(u64, Result<update::Check<update::Available>, String>),
    InstallUpdateConfirmed(String),
    InstallUpdate,
    CancelUpdateDownload,
    UpdateProgress(u64, update::Progress),
    UpdateDownloaded(u64, DownloadResult),
    UpdateHandoff(Result<update::InstallSession, String>),
    OpenRelease,
    OpenGuide,
    OpenWebsite,
    ExternalPageOpened(&'static str, Result<(), String>),
    Tick,
    HostRoutes(u64, serde_json::Value),
    #[cfg(target_os = "macos")]
    MacTrayPumped(Result<mac_desktop::Events, mac_desktop::DockFailure>),
    ToggleGroup(String),
    GroupPage(String, bool),
    GroupDelay(String),
    GroupDelayProgress(u64, String, String, u32),
    GroupDelayDone(u64, String, Result<BTreeMap<String, u32>, String>),
    NodeDelay(String),
    NodeDelayDone(u64, String, Result<u32, String>),
    ApplicationRulesTestNodes(String),
    ApplicationRulesDelayProgress(u64, String, String, u32),
    ApplicationRulesDelayDone(u64, String, String, Result<BTreeMap<String, u32>, String>),
    Tray(tray::Command),
    ShowWindow(Option<desktop_runtime::window::Id>),
    SiteAll,
    SiteCancel,
    IntervalInput(String),
    SaveInterval,
    SubscriptionIntervalInput(String),
    SaveSubscriptionInterval,
    UpdateIntervalInput(String),
    SaveUpdateInterval,
    GeoIntervalInput(String),
    SaveGeoInterval,
    PacIntervalInput(String),
    SavePacInterval,
    BackupWebdavUrlInput(String),
    SaveBackupWebdavUrl,
    FakeIpEditor(bool),
    FakeIpInput(String),
    FakeIpAdd,
    FakeIpRemove(String),
    FakeIpRestoreDefaults,
    PeriodicDelay,
    PeriodicDone(u64, Result<BTreeMap<String, u32>, String>),
    SiteProbe(String),
    SiteDone(u64, String, Result<ip_check::CheckResult, String>),
    Probe(String),
    NetworkTool(i32),
    ProbeCancel,
    PacSettingsDone(Box<pac_settings::Reply>),
    ProbeDone(u64, Result<network_tools::Report, String>),
    OverviewNetworkRefresh,
    OverviewServicesRefresh,
    OverviewPrivacy,
    OverviewHost(u64, Result<platform::HostInfo, String>),
    OverviewDns(u64, Result<(Vec<String>, u128), String>),
    OverviewExit(u64, Result<ip_check::CheckResult, String>),
    OverviewService(u64, usize, Result<peko::overview::Status, String>),
    Window((desktop_runtime::window::Id, desktop_runtime::window::Event)),
    #[cfg(windows)]
    SystemExit,
    ExitWindowState(Option<(desktop_runtime::Size, bool, Option<bool>)>),
    ExitFinished(Result<(), String>),
    ImportPluginInstalled(Result<peko_client_core::import_plugins::InstalledPlugin, String>),
    ProfilePluginBindingLoaded(
        String,
        Result<Option<peko_client_core::import_plugins::ProfilePluginBindingView>, String>,
    ),
    DoctorOpen,
    DoctorRun,
    DoctorOnline(bool),
    DoctorCategory(String),
    DoctorOnlyIssues(bool),
    DoctorToggleItem(String),
    DoctorFixAll,
    DoctorFixPreview,
    DoctorFixOne(String, bool),
    DoctorJump(String, String),
    DoctorDismissFix,
    DoctorLoaded(u64, Result<peko_client_core::doctor::DoctorReport, String>),
    DoctorFixDone(u64, Result<peko_client_core::doctor::FixReport, String>),
    TrafficRefresh,
    TrafficLoaded(
        u64,
        Result<peko_client_runtime::control::TrafficLedgerEnvelope, String>,
    ),
    TrafficToggleSettings,
    TrafficToggleDim(peko_client_core::api::TrafficGroupBy),
    TrafficApplyPreset(i32),
    TrafficSetRange(i32),
    TrafficSetScope(i32),
    TrafficSetSearch(String),
    TrafficSetSort(i32),
    TrafficSetPage(String),
    TrafficAddFilter(String, String),
    TrafficRemoveFilter(String),
    TrafficClearFilters,
    TrafficOpenDetail(String),
    TrafficDetailLoaded(u64, Result<traffic::DetailBreakdown, String>),
    TrafficDetailRuleLoaded(u64, application_rules_view::ReadResult),
    TrafficDetailRuleSelect {
        context: u64,
        index: usize,
    },
    TrafficDetailRuleRouteMode(peko_client_core::application_rules::RouteMode),
    TrafficDetailHostRule {
        host: String,
        action: String,
    },
    TrafficDetailRuleSave,
    TrafficDetailRuleSaved(u64, application_rules_view::SaveResult),
    TrafficDetailRouteApp,
    TrafficClearRequest,
    TrafficCleared(Result<(), String>),
    BrowserExtensionStatus,
    BrowserExtensionInstall,
    BrowserExtensionUninstall,
    BrowserExtensionOpenRepo,
    BrowserExtensionDone(Box<browser_extension::Reply>),
    PluginsLoaded(Result<plugins::LoadedPlugins, String>),
    PluginInstalled(Result<peko_client_core::plugins::ManagedPluginView, String>),
    PluginChecked(Result<Vec<peko_client_core::plugins::PluginCheckReport>, String>),
    PluginUpdated(Result<Vec<peko_client_core::plugins::PluginUpdateReport>, String>),
    PluginSwitched(Result<peko_client_core::plugins::ManagedPluginView, String>),
    PluginActionDone(bool, Result<String, String>),
    PluginStoreRefreshed(Result<peko_client_core::plugins::PluginStoreCatalogCache, String>),
    PluginStoreSourcesUpdated(Result<Vec<String>, String>),
}

enum NetworkResult {
    Report(network_tools::Report),
    Cancelled,
    ProtectionPending,
    Failed(String),
}

impl NetworkResult {
    fn lines(&self, language: Language) -> Vec<String> {
        match self {
            Self::Report(report) => report.lines_in(language),
            Self::Cancelled => vec![shared_messages::network_tool_cancelled(language).into()],
            Self::ProtectionPending => vec![messages::claude_protection_changing(language).into()],
            Self::Failed(error) => vec![shared_messages::network_tool_failed(
                language,
                peko_client_core::error_message::localize(error, language),
            )],
        }
    }

    fn codes(&self) -> Vec<&'static str> {
        match self {
            Self::Report(report) => report.entries.iter().map(|entry| entry.code).collect(),
            Self::Cancelled => vec!["cancelled"],
            Self::ProtectionPending | Self::Failed(_) => Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum CoreActivity {
    #[default]
    Idle,
    Starting,
    Reloading,
}

#[derive(Debug, Clone)]
struct SubscriptionReply {
    import: bool,
    edit_plugin: bool,
    updated: bool,
    updated_active: bool,
    reauth_profile: Option<String>,
    retry_activate: Option<String>,
    view_revision: u64,
    settings: Settings,
    profiles: Vec<Profile>,
    notice: Result<String, String>,
    conflict: Option<peko_client_runtime::engine::PendingSubscriptionConflict>,
}

struct App {
    confirmation: Option<desktop_view::Confirmation>,
    profile_editor: Option<desktop_view::ProfileEditor>,
    profile_extension: Option<profile_extension::Editor>,
    lb_editor: Option<load_balance::LbEditor>,
    group_health: Option<load_balance::GroupHealthViewer>,
    import_plugins: Option<import_plugins::ImportPluginManager>,
    subscription_conflict: Option<peko_client_runtime::engine::PendingSubscriptionConflict>,
    import_open: bool,
    import_mode: import_plugins::ImportMode,
    import_plugin_form: import_plugins::PluginFormDraft,
    accent_open: bool,
    connection_detail: Option<String>,
    log_level: Option<logs::Level>,
    log_detail: Option<String>,
    diagnosing: bool,
    issue_events: VecDeque<serde_json::Value>,
    connection_lookup: connection_lookup::Lookup,
    connection_diagnostics: request_diagnostics::State,
    picking_file: bool,
    backup_scope: RestoreScope,
    backup_busy: bool,
    backup_action: &'static str,
    backup_receipt: Option<backup::RemoteReceipt>,
    application_rules: application_rules_view::State,
    proxy_sub_filter: String,
    application_capture: application_capture_view::State,
    theme_pack_revision: i32,
    system_dark: bool,
    engine: Option<Arc<Mutex<Engine>>>,
    view_revision: u64,
    backend_remote: bool,
    page: Page,
    settings: Settings,
    presentation_language: Language,
    rule_state: rules_view::State,
    rule_library: rule_library::State,
    claude: claude_view::State,
    doctor: doctor::State,
    traffic: traffic::State,
    profiles: Vec<Profile>,
    snapshot: Snapshot,
    network_watch: network_watch::Watch,
    busy: bool,
    working: bool,
    working_action: String,
    subscription_busy: bool,
    subscription_updating_id: Option<String>,
    core_activity: CoreActivity,
    core_stopped_by_user: bool,
    subscription_reloads_core: bool,
    pub(super) yaml_reloading: bool,
    pub(super) profile_extension_reloading: bool,
    pub(super) load_balance_reloading: bool,
    pending_refresh: bool,
    queued_actions: VecDeque<Action>,
    probing: bool,
    pac_settings: pac_settings::State,
    browser_extension: browser_extension::State,
    plugins: plugins::State,
    network_tool: i32,
    network_codes: Vec<&'static str>,
    visible: bool,
    copy_request: Option<desktop_view::CopyRequest>,
    copy_result: Option<(i32, bool)>,
    hidden_ticks: u8,
    refresh_failure: Option<notice::RefreshFailure>,
    group_expansion: BTreeMap<String, bool>,
    group_offsets: BTreeMap<String, usize>,
    testing_groups: BTreeMap<String, BTreeSet<String>>,
    testing_target_batches: BTreeMap<String, BTreeSet<String>>,
    testing_nodes: BTreeSet<String>,
    node_delays: BTreeMap<String, u32>,
    node_sort: NodeSort,
    proxy_order: RefCell<BTreeMap<peko::api::Text, Vec<usize>>>,
    connection_sort: ConnectionSort,
    connection_order: RefCell<Option<Vec<usize>>>,
    delay_generation: u64,
    periodic_generation: u64,
    delay_aborters: BTreeMap<String, AbortHandle>,
    target_batch_aborters: BTreeMap<String, AbortHandle>,
    node_delay_aborters: BTreeMap<String, AbortHandle>,
    periodic_aborter: Option<AbortHandle>,
    recovery_aborter: Option<AbortHandle>,
    tray: Option<tray::Guard>,
    tray_startup: Option<tray::Startup>,
    tray_failure: Option<String>,
    tray_startup_report: serde_json::Value,
    startup_trace: startup::Trace,
    tray_close_requested: Option<desktop_runtime::window::Id>,
    #[cfg(target_os = "macos")]
    mac_reopen_ready: bool,
    #[cfg(target_os = "macos")]
    last_mac_dock_status: Option<peko::icons::Status>,
    #[cfg(target_os = "macos")]
    last_mac_tray_visual: Option<peko::icons::TrayVisual>,
    site_queue: VecDeque<String>,
    interval_input: String,
    subscription_interval_input: String,
    update_interval_input: String,
    geo_interval_input: String,
    pac_interval_input: String,
    backup_webdav_url_input: String,
    update_schedule: update::schedule::Schedule,
    fake_ip_editor: bool,
    fake_ip_input: String,
    fake_ip_error: String,
    periodic_testing: bool,
    site_results: Vec<ResultSlot>,
    site_category: CategoryFilter,
    site_status: StatusFilter,
    site_region: RegionFilter,
    site_detail: Option<usize>,
    site_show_results: bool,
    site_has_run: bool,
    site_generation: u64,
    site_aborters: BTreeMap<String, AbortHandle>,
    site_busy: BTreeSet<String>,
    overview: overview::Overview,
    privacy_hidden: bool,
    exiting: bool,
    system_exit_requested: bool,
    notice: String,
    notice_followups: Vec<String>,
    error: bool,
    notice_critical: bool,
    notice_network_recovery: bool,
    unreachable_notice: Option<notice::UnreachableNotice>,
    notice_update_actions: bool,
    update_check_notice: Option<notice::UpdateCheckNotice>,
    notice_update_failure: bool,
    notice_copy_failed: bool,
    notice_reauth_profile: Option<String>,
    update_check_notice_revision: Option<u64>,
    pending_update_failure: Option<String>,
    installation_root: Option<std::path::PathBuf>,
    seasonal_greeting_seen: bool,
    installation_notice: Option<(std::path::PathBuf, update::InstallationStatus)>,
    core_failure: Option<String>,
    notice_visible: bool,
    notice_started: Option<std::time::Instant>,
    notice_revision: u64,
    notice_timer: Option<desktop_runtime::task::Handle>,
    notification_busy: bool,
    notification_checking: bool,
    notification_prepared: bool,
    notification_guide_pending: bool,
    query: String,
    list_offset: usize,
    profile_name: String,
    profile_source: String,
    profile_age_key: String,
    import_age_key_reset: i32,
    edit_age_key_reset: i32,
    mixed_port: String,
    window_width: String,
    window_height: String,
    size_revision: u64,
    size_pending: bool,
    window_opening: bool,
    window_state: window_state::State,
    window_state_revision: u64,
    window_state_debounce: Option<desktop_runtime::task::Handle>,
    dark: bool,
    autostart: bool,
    test_url: String,
    test_results: Vec<String>,
    network_result: Option<NetworkResult>,
    network_test_generation: u64,
    network_test_task: Option<desktop_runtime::task::Handle>,
    geo_status: String,
    geo_updating: bool,
    updates: update::State,
}

async fn initialize_engine() -> anyhow::Result<CoreHandle> {
    let engine = tokio::task::spawn_blocking(|| startup_store().and_then(Engine::new)).await??;
    let engine = Arc::new(Mutex::new(engine));
    peko::control::serve(&engine, peko::control::Owner::Gui).await?;
    Ok(CoreHandle(engine))
}

impl App {
    fn new(
        tray_startup: Option<tray::Startup>,
        window_state: window_state::State,
    ) -> (Self, Task<Message>) {
        let mut app =
            Self::initial_state(Err(anyhow::anyhow!("正在初始化内核与配置…")), tray_startup);
        // Read the small settings file before creating the first surface. Core,
        // Geo and network initialization remain on the background worker.
        if let Ok(settings) = startup_store().and_then(|store| store.load_settings()) {
            app.system_dark = settings.dark;
            app.settings = settings;
            app.sync_appearance();
        }
        app.presentation_language = app.settings.language.resolve_desktop();
        app.set_window_size(window_state.size());
        app.window_state = window_state;
        app.prepare_initialization(update::startup_outcome());
        app.installation_root = Store::default_root().ok();
        app.theme_pack_revision = app
            .installation_root
            .as_deref()
            .map_or(0, peko_client_core::config::theme_pack::revision);
        app.read_installation_notice(None);
        app.trace_startup("process_start");
        if let Ok(store) = startup_store() {
            app.startup_trace.persist(store.root);
        }
        let task = Task::perform(
            async {
                initialize_engine()
                    .await
                    .map_err(|error| format!("初始化失败：{error:#}"))
            },
            Message::CoreReady,
        );
        (
            app,
            Task::batch([
                task,
                #[cfg(target_os = "linux")]
                Task::perform(
                    async {
                        tokio::task::spawn_blocking(platform::desktop_startup_diagnostics)
                            .await
                            .unwrap_or_else(|_| serde_json::json!({
                                "state":"unavailable","reason":"startup_environment_worker_failed"
                            }))
                    },
                    Message::StartupEnvironment,
                ),
                desktop_runtime::window::latest().map(Message::ReadWindowSize),
                desktop_runtime::system::theme().map(Message::SystemTheme),
            ]),
        )
    }

    fn prepare_initialization(&mut self, update_outcome: Option<(String, bool)>) {
        self.core_failure = None;
        self.error = false;
        self.notice_visible = false;
        self.notice_critical = false;
        self.notice_update_failure = false;
        self.notice_copy_failed = false;
        self.busy = true;
        self.working = true;
        self.core_activity = CoreActivity::Starting;
        if let Some(error) = self.tray_failure.clone() {
            self.show_notice(tray_unavailable(&error), true);
        }
        if let Some((message, error)) = update_outcome {
            self.update_outcome(message, error);
        }
    }

    fn initial_state(
        created: anyhow::Result<Engine>,
        mut tray_startup: Option<tray::Startup>,
    ) -> Self {
        let (
            engine,
            settings,
            profiles,
            geo_status,
            application_capture,
            application_rules,
            notice,
            error,
        ) = match created {
            Ok(engine) => {
                let settings = engine.settings.clone();
                let profiles = engine.profiles.clone();
                let geo_status = engine.geo_manifest.display_status();
                let application_capture = engine.application_capture_state();
                let mut application_rules = application_rules_view::State::default();
                application_rules.loopback_ingress_supported = engine.loopback_ingress_supported();
                application_rules.override_prepend_rules_count =
                    application_rules_view::active_override_prepend_count(&engine);
                (
                    Some(Arc::new(Mutex::new(engine))),
                    settings,
                    profiles,
                    geo_status,
                    application_capture,
                    application_rules,
                    "内核与 Geo 数据已就绪，正在自动启动当前配置…".into(),
                    false,
                )
            }
            Err(e) => (
                None,
                Settings::default(),
                vec![],
                String::new(),
                None,
                application_rules_view::State::default(),
                format!("初始化失败：{e:#}"),
                true,
            ),
        };
        let mut tray_startup_report = serde_json::Value::Null;
        let (tray, tray_failure, notice, error) =
            match tray_startup.as_ref().and_then(tray::Startup::poll) {
                Some(Ok(tray)) => {
                    tray_startup_report = tray_startup.as_ref().unwrap().diagnostics();
                    tray_startup = None;
                    (Some(tray), None, notice, error)
                }
                Some(Err(e)) => {
                    tray_startup_report = tray_startup.as_ref().unwrap().diagnostics();
                    tray_startup = None;
                    let notice = format!("{notice} {}", tray_unavailable(&e));
                    (None, Some(e), notice, true)
                }
                None => (None, None, notice, error),
            };
        let core_failure = engine.is_none().then(|| notice.clone());
        Self {
            confirmation: None,
            profile_editor: None,
            profile_extension: None,
            lb_editor: None,
            group_health: None,
            import_plugins: None,
            subscription_conflict: None,
            import_open: false,
            import_mode: import_plugins::ImportMode::default(),
            import_plugin_form: import_plugins::PluginFormDraft::default(),
            accent_open: false,
            connection_detail: None,
            log_level: None,
            log_detail: None,
            connection_lookup: connection_lookup::Lookup::default(),
            connection_diagnostics: request_diagnostics::State::default(),
            picking_file: false,
            backup_scope: RestoreScope::ProfilesOnly,
            backup_busy: false,
            backup_action: "",
            backup_receipt: None,
            application_rules,
            proxy_sub_filter: String::new(),
            application_capture: application_capture_view::State::with_latest(application_capture),
            theme_pack_revision: 0,
            system_dark: settings.dark,
            rule_state: rules_view::State {
                geo_source: settings.geo_source,
                ..Default::default()
            },
            rule_library: rule_library::State::default(),
            claude: claude_view::State::default(),
            doctor: doctor::State::default(),
            traffic: traffic::State::default(),
            node_sort: settings.node_sort,
            interval_input: settings.delay_interval_minutes.to_string(),
            subscription_interval_input: settings.subscription_update_interval_minutes.to_string(),
            update_interval_input: settings.update_check_interval_minutes.to_string(),
            geo_interval_input: settings.geo_update_interval_minutes.to_string(),
            pac_interval_input: settings.pac_update_interval_minutes.to_string(),
            backup_webdav_url_input: settings.webdav_backup_url.clone(),
            update_schedule: update::schedule::Schedule::default(),
            fake_ip_editor: false,
            fake_ip_input: String::new(),
            fake_ip_error: String::new(),
            periodic_testing: false,
            mixed_port: settings.mixed_port.to_string(),
            window_width: format!("{:.0}", DEFAULT_WINDOW_SIZE.width),
            window_height: format!("{:.0}", DEFAULT_WINDOW_SIZE.height),
            size_revision: 0,
            size_pending: false,
            window_opening: false,
            window_state: window_state::State::default(),
            window_state_revision: 0,
            window_state_debounce: None,
            dark: settings.dark,
            autostart: platform::autostart_enabled().unwrap_or(false),
            view_revision: 0,
            backend_remote: false,
            engine,
            presentation_language: Language::SimplifiedChinese,
            settings,
            profiles,
            geo_status,
            geo_updating: false,
            notice,
            notice_followups: Vec::new(),
            error,
            notice_critical: core_failure.is_some(),
            notice_network_recovery: false,
            unreachable_notice: None,
            notice_update_actions: false,
            update_check_notice: None,
            notice_update_failure: false,
            notice_copy_failed: false,
            notice_reauth_profile: None,
            update_check_notice_revision: None,
            pending_update_failure: None,
            installation_root: None,
            seasonal_greeting_seen: false,
            installation_notice: None,
            core_failure,
            notice_visible: error,
            notice_started: error.then(std::time::Instant::now),
            notice_revision: 0,
            notice_timer: None,
            diagnosing: false,
            issue_events: VecDeque::new(),
            notification_busy: false,
            notification_checking: false,
            notification_prepared: false,
            notification_guide_pending: false,
            page: Page::Home,
            snapshot: Snapshot::default(),
            network_watch: network_watch::Watch::default(),
            busy: false,
            working: false,
            working_action: String::new(),
            subscription_busy: false,
            subscription_updating_id: None,
            core_activity: CoreActivity::Idle,
            core_stopped_by_user: false,
            subscription_reloads_core: false,
            yaml_reloading: false,
            profile_extension_reloading: false,
            load_balance_reloading: false,
            pending_refresh: false,
            queued_actions: VecDeque::new(),
            probing: false,
            pac_settings: Default::default(),
            browser_extension: Default::default(),
            plugins: Default::default(),
            network_tool: 0,
            network_codes: Vec::new(),
            visible: !background_start() || (tray.is_none() && tray_startup.is_none()),
            copy_request: None,
            copy_result: None,
            hidden_ticks: 0,
            refresh_failure: None,
            group_expansion: BTreeMap::new(),
            group_offsets: BTreeMap::new(),
            testing_groups: BTreeMap::new(),
            testing_target_batches: BTreeMap::new(),
            testing_nodes: BTreeSet::new(),
            node_delays: BTreeMap::new(),
            proxy_order: RefCell::new(BTreeMap::new()),
            connection_sort: ConnectionSort::default(),
            connection_order: RefCell::new(None),
            delay_generation: 0,
            periodic_generation: 0,
            delay_aborters: BTreeMap::new(),
            target_batch_aborters: BTreeMap::new(),
            node_delay_aborters: BTreeMap::new(),
            periodic_aborter: None,
            recovery_aborter: None,
            tray,
            tray_startup,
            tray_failure,
            tray_startup_report,
            startup_trace: startup::Trace::new(background_start(), update_restart()),
            tray_close_requested: None,
            #[cfg(target_os = "macos")]
            mac_reopen_ready: false,
            #[cfg(target_os = "macos")]
            last_mac_dock_status: None,
            #[cfg(target_os = "macos")]
            last_mac_tray_visual: None,
            site_queue: VecDeque::new(),
            site_results: vec![],
            site_category: CategoryFilter::All,
            site_status: StatusFilter::All,
            site_region: RegionFilter::All,
            site_detail: None,
            site_show_results: false,
            site_has_run: false,
            site_generation: 0,
            site_aborters: BTreeMap::new(),
            site_busy: BTreeSet::new(),
            overview: Default::default(),
            privacy_hidden: false,
            exiting: false,
            system_exit_requested: false,
            query: String::new(),
            list_offset: 0,
            profile_name: String::new(),
            profile_source: String::new(),
            profile_age_key: String::new(),
            import_age_key_reset: 0,
            edit_age_key_reset: 0,
            test_url: "https://www.gstatic.com/generate_204".into(),
            test_results: vec![],
            network_result: None,
            network_test_generation: 0,
            network_test_task: None,
            updates: update::State::default(),
        }
    }

    fn ready_to_retry(&self) -> bool {
        !self.snapshot.running
            && !self.core_stopped_by_user
            && self.claude.protection_pending.is_none()
            && !self.busy
            && !self.working
            && !self.exiting
            && !self.updates.busy()
    }

    pub(super) fn core_starting(&self) -> bool {
        if self.exiting || self.snapshot.running {
            return false;
        }
        self.core_activity == CoreActivity::Starting
            || self.doctor.fixing_core == CoreActivity::Starting
            || matches!(
                self.snapshot.core_recovery,
                Some(CoreRecoveryStatus::Retrying)
            )
    }

    pub(super) fn core_reloading(&self) -> bool {
        if self.exiting || !self.snapshot.running {
            return false;
        }
        self.core_activity == CoreActivity::Reloading
            || self.doctor.fixing_core == CoreActivity::Reloading
            || self.subscription_reloads_core
            || self.yaml_reloading
            || self.profile_extension_reloading
            || self.load_balance_reloading
            || self
                .application_rules
                .saving_for(self.settings.active_profile.as_deref())
            || self.application_capture.saving()
    }

    fn action_reloads_core(&self, action: &Action) -> bool {
        if !self.snapshot.running {
            return false;
        }
        let active = self.settings.active_profile.as_deref();
        match action {
            Action::SavePorts(_)
            | Action::Activate(_)
            | Action::ClaudeProtection(_)
            | Action::RestoreBackup { .. } => true,
            Action::SaveRules(id, _, _) | Action::DeleteProfile(id) => active == Some(id.as_str()),
            Action::DnsOverride(_)
            | Action::DnsMode(_)
            | Action::DnsAntiPollution(_)
            | Action::FakeIp(_)
            | Action::FakeIpExcludeCn(_)
            | Action::FakeIpExcludePrivate(_)
            | Action::FakeIpAdd(_)
            | Action::FakeIpRemove(_)
            | Action::FakeIpRestoreDefaults
            | Action::FakeIpFilterPreset(_)
            | Action::Ipv6(_)
            | Action::Udp(_)
            | Action::SubscriptionGroupConflict(_)
            | Action::RoutingPipelineOrder(_)
            | Action::ApplicationProxyMode(_)
            | Action::LogLevel(_)
            | Action::TrafficStatsEnabled(_)
            | Action::TrafficStatsRecordHosts(_)
            | Action::TrafficStatsRecordApps(_) => active.is_some(),
            Action::RuleLibrary(command) => match command.as_ref() {
                peko::control::Command::RuleSetBindings { profile_id, .. }
                | peko::control::Command::RuleSetApplyScheme { profile_id, .. } => {
                    active == Some(profile_id.as_str())
                }
                peko::control::Command::RuleSetImport { draft, .. } => {
                    draft.id.is_some() && active.is_some()
                }
                peko::control::Command::RuleSetRefresh { .. }
                | peko::control::Command::RuleSetRefreshAll
                | peko::control::Command::RuleSetRemove { .. } => active.is_some(),
                _ => false,
            },
            _ => false,
        }
    }

    fn auto_check_update(&mut self) -> Task<Message> {
        if self.update_schedule.due(
            self.settings.update_check_interval_minutes,
            std::time::Instant::now(),
        ) && !self.working
            && self.queued_actions.is_empty()
        {
            self.check_update(true)
        } else {
            Task::none()
        }
    }

    fn check_update(&mut self, scheduled: bool) -> Task<Message> {
        if self.exiting
            || self.settings.claude_protection.is_some()
            || self.claude.protection_pending.is_some()
            || !self.updates.begin()
        {
            return Task::none();
        }
        self.update_schedule.checked(std::time::Instant::now());
        let proxy_port = self
            .snapshot
            .running
            .then_some(self.settings.download_ports());
        let include_prereleases = self.settings.update_prereleases;
        let id = self.updates.check_id;
        Task::perform(
            async move {
                peko_client_core::runtime::diagnostics::track(
                    "update_check",
                    scheduled,
                    update::check_with_prereleases(proxy_port, include_prereleases),
                )
                .await
                .map_err(|error| error.to_string())
            },
            move |result| Message::UpdateChecked(id, result),
        )
    }

    fn dispatch_subscription(&mut self, action: Action) -> Task<Message> {
        if self.exiting
            || self.subscription_busy
            || self.settings.claude_protection.is_some()
            || self.claude.protection_pending.is_some()
            || self.updates.install_pending
            || self.updates.installing.is_some()
        {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let language = self.presentation_language;
        self.subscription_busy = true;
        self.subscription_updating_id = match &action {
            Action::UpdateProfile(id) => Some(id.clone()),
            _ => None,
        };
        let active = self.settings.active_profile.as_deref();
        self.subscription_reloads_core = self.snapshot.running
            && match &action {
                Action::UpdateProfile(id) => active == Some(id.as_str()),
                Action::EditProfilePlugin { request, .. } => {
                    (request.refresh || request.reauth) && active == Some(request.id.as_str())
                }
                _ => false,
            };
        Task::perform(
            async move {
                let (import, edit_plugin, updated, updated_id, retry_activate, conflict, outcome) =
                    match action {
                        Action::Import(name, source, age_key) => (
                            true,
                            false,
                            false,
                            None,
                            None,
                            None,
                            Engine::import_shared(&engine, name, source, None, age_key)
                                .await
                                .map(|()| messages::action_config_imported(language).into()),
                        ),
                        Action::ImportWithPlugin {
                            plugin_id,
                            name,
                            raw_input,
                            fields,
                        } => (
                            true,
                            false,
                            false,
                            None,
                            None,
                            None,
                            Engine::import_with_plugin_shared(
                                &engine, plugin_id, name, raw_input, fields, None,
                            )
                            .await
                            .map(|receipt| {
                                let mut text: String =
                                    messages::action_config_imported(language).into();
                                if !receipt.warnings.is_empty() {
                                    text.push('\n');
                                    text.push_str(&receipt.warnings.join("\n"));
                                }
                                text
                            }),
                        ),
                        Action::EditProfilePlugin {
                            request,
                            retry_activate,
                        } => {
                            let profile_id = request.id.clone();
                            let refreshed = request.refresh || request.reauth;
                            let result = Engine::edit_profile_plugin_shared(&engine, request, None)
                                .await
                                .map(|receipt| {
                                    let mut text: String = if refreshed {
                                        messages::action_subscription_updated(language).into()
                                    } else {
                                        messages::action_subscription_edited(language).into()
                                    };
                                    if !receipt.warnings.is_empty() {
                                        text.push('\n');
                                        text.push_str(&receipt.warnings.join("\n"));
                                    }
                                    text
                                });
                            (
                                false,
                                true,
                                refreshed,
                                Some(profile_id.clone()),
                                retry_activate.then_some(profile_id),
                                None,
                                result,
                            )
                        }
                        Action::UpdateProfile(id) => {
                            let profile = engine
                                .lock()
                                .await
                                .profiles
                                .iter()
                                .find(|profile| profile.id == id)
                                .cloned();
                            let (conflict, result) = match profile {
                                Some(profile) => match Engine::update_profile_interactive(
                                    &engine,
                                    profile.name,
                                    profile.source,
                                    profile.id,
                                )
                                .await
                                {
                                    Ok(peko_client_runtime::engine::SubscriptionUpdateOutcome::Updated) => {
                                        (None, Ok(messages::action_subscription_updated(language).into()))
                                    }
                                    Ok(peko_client_runtime::engine::SubscriptionUpdateOutcome::Conflict(
                                        pending,
                                    )) => (Some(pending), Ok(String::new())),
                                    Err(error) => (None, Err(error)),
                                },
                                None => (None, Err(anyhow::anyhow!("配置不存在"))),
                            };
                            (
                                false,
                                false,
                                conflict.is_none(),
                                Some(id),
                                None,
                                conflict,
                                result,
                            )
                        }
                        _ => {
                            unreachable!(
                                "dispatch_subscription handles only Import, ImportWithPlugin, EditProfilePlugin and UpdateProfile"
                            )
                        }
                    };
                let reauth_profile = outcome
                    .as_ref()
                    .err()
                    .and_then(peko_client_core::import_plugins::reauth_error_message)
                    .and_then(|_| updated_id.clone());
                let notice = outcome.map_err(|e| format!("{e:#}"));
                let engine = engine.lock().await;
                if let Err(error) = &notice {
                    engine.record_failure(error);
                }
                let updated_active =
                    updated && updated_id.as_deref() == engine.settings.active_profile.as_deref();
                SubscriptionReply {
                    import,
                    edit_plugin,
                    updated: updated && notice.is_ok(),
                    updated_active: updated_active && notice.is_ok(),
                    reauth_profile,
                    retry_activate: notice.is_ok().then_some(retry_activate).flatten(),
                    view_revision: engine.view_revision(),
                    settings: engine.settings.clone(),
                    profiles: engine.profiles.clone(),
                    notice,
                    conflict,
                }
            },
            |reply| Message::SubscriptionFinished(Box::new(reply)),
        )
    }

    pub(super) fn hardware_acceleration_pending(&self) -> bool {
        self.queued_actions
            .iter()
            .any(|action| matches!(action, Action::HardwareAcceleration(_)))
    }

    fn dispatch(&mut self, mut action: Action) -> Task<Message> {
        if matches!(action, Action::Refresh)
            && self.visible
            && self.page == Page::Rules
            && self.rule_state.document.is_none()
            && let Some(id) = self.settings.active_profile.clone()
        {
            action = Action::LoadRules(id);
        }
        let scope = if self.visible {
            self.page.scope()
        } else {
            Scope::Other
        };
        self.dispatch_scope(action, scope)
    }

    fn dispatch_scope(&mut self, action: Action, scope: Scope) -> Task<Message> {
        if matches!(action, Action::RequestDiagnostics { revision, .. } if revision != self.view_revision)
        {
            return Task::none();
        }
        if matches!(action, Action::Mode(_))
            && (self.settings.claude_protection.is_some()
                || self.claude.protection_pending.is_some())
        {
            self.show_notice(
                messages::claude_mode_locked(self.presentation_language).into(),
                false,
            );
            return Task::none();
        }
        if matches!(action, Action::Select(..))
            && (self.settings.claude_protection.is_some()
                || self.claude.protection_pending.is_some())
        {
            self.show_notice(
                messages::claude_node_locked(self.presentation_language).into(),
                false,
            );
            return Task::none();
        }
        if (self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some())
            && !action.allowed_during_protection()
        {
            return Task::none();
        }
        if matches!(action, Action::ClaudeProtection(true)) {
            self.updates.pause_for_protection();
        }
        if (self.updates.install_pending || self.updates.installing.is_some())
            && !matches!(
                action,
                Action::Refresh | Action::DisableHardwareAccelerationFallback
            )
        {
            return Task::none();
        }
        if !self.exiting {
            // Coalesce rapid appearance clicks while a network operation owns the engine.
            self.queued_actions.retain(|queued| {
                !matches!(
                    (&action, queued),
                    (Action::Appearance(_), Action::Appearance(_))
                        | (Action::ThemeChoice(_), Action::ThemeChoice(_))
                        | (Action::Accent(_), Action::Accent(_))
                        | (Action::TextScale(_), Action::TextScale(_))
                        | (
                            Action::HardwareAcceleration(_)
                                | Action::DisableHardwareAccelerationFallback,
                            Action::HardwareAcceleration(_)
                                | Action::DisableHardwareAccelerationFallback
                        )
                )
            });
            let force_queue = matches!(action, Action::DisableHardwareAccelerationFallback);
            if (self.engine.is_some() || self.busy)
                && (self.queued_actions.len() < 16 || force_queue)
                && action.preview_appearance(&mut self.settings)
            {
                for queued in &self.queued_actions {
                    queued.preview_appearance(&mut self.settings);
                }
                self.sync_appearance();
            }
        }
        if !self.exiting && matches!(action, Action::Start) {
            self.core_stopped_by_user = false;
        }
        if self.busy || self.exiting {
            if matches!(action, Action::Refresh) {
                self.pending_refresh = true;
            } else if !self.exiting {
                if matches!(action, Action::DisableHardwareAccelerationFallback)
                    && self.queued_actions.len() >= 16
                {
                    let _ = self.queued_actions.pop_back();
                }
                if self.queued_actions.len() < 16 {
                    self.queued_actions.push_back(action);
                }
            }
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        if matches!(
            action,
            Action::Start
                | Action::Stop
                | Action::SavePorts(..)
                | Action::DnsOverride(_)
                | Action::DnsMode(_)
                | Action::DnsAntiPollution(_)
                | Action::FakeIp(_)
                | Action::FakeIpExcludeCn(_)
                | Action::FakeIpExcludePrivate(_)
                | Action::FakeIpAdd(_)
                | Action::FakeIpRemove(_)
                | Action::FakeIpRestoreDefaults
                | Action::Ipv6(_)
                | Action::Udp(_)
                | Action::ClaudeProtection(_)
                | Action::SaveRules(..)
                | Action::Activate(_)
                | Action::DeleteProfile(_)
                | Action::Mode(_)
                | Action::ProxyMode(_)
                | Action::ToggleProxy(_)
                | Action::Select(_, _)
                | Action::RoutingPipelineOrder(_)
                | Action::ApplicationProxyMode(_)
        ) {
            self.reset_network_results();
            self.invalidate_connection_view();
        }
        if matches!(action, Action::RequestDiagnostics { .. }) {
            self.invalidate_connection_view();
        }
        if matches!(
            action,
            Action::Start
                | Action::Stop
                | Action::ProxyMode(_)
                | Action::ToggleProxy(_)
                | Action::ClaudeProtection(_)
                | Action::Ipv6(_)
        ) {
            self.network_watch.transition(true);
        }
        self.busy = true;
        self.working = !matches!(action, Action::Refresh);
        self.working_action = match &action {
            Action::Activate(id) => format!("activate:{id}"),
            Action::EditProfile(..) => "edit-profile".into(),
            Action::DeleteProfile(_) => "delete-profile".into(),
            Action::SaveRules(..) => "save-rules".into(),
            Action::RestoreBackup { .. } => "restore-backup".into(),
            Action::SavePorts(_) => "save-ports".into(),
            Action::FakeIpAdd(_)
            | Action::FakeIpRemove(_)
            | Action::FakeIpRestoreDefaults
            | Action::FakeIpFilterPreset(_)
            | Action::FakeIpExcludeCn(_)
            | Action::FakeIpExcludePrivate(_) => "fake-ip".into(),
            Action::RuleLibrary(command) => match command.as_ref() {
                peko::control::Command::RuleSetList => "rule-set-list".into(),
                peko::control::Command::RuleSetRefreshAll => "rule-set-refresh-all".into(),
                peko::control::Command::RuleSetRefresh { .. } => "rule-set-refresh".into(),
                peko::control::Command::RuleSetPreview { .. } => "rule-set-preview".into(),
                peko::control::Command::RuleSetImportPresets { .. } => "rule-set-preset".into(),
                peko::control::Command::RuleSetApplyScheme { .. } => "rule-set-scheme".into(),
                peko::control::Command::RuleSetImport { .. } => "rule-set-import".into(),
                peko::control::Command::RuleSetBindings { .. } => "rule-set-bind".into(),
                peko::control::Command::RuleSetRemove { .. } => "rule-set-remove".into(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        self.core_activity = if matches!(action, Action::Start) {
            CoreActivity::Starting
        } else if self.action_reloads_core(&action) {
            CoreActivity::Reloading
        } else {
            CoreActivity::Idle
        };
        if let Action::ClaudeProtection(enabled) = &action {
            self.claude.protection_pending = Some(*enabled);
        }
        let context = commands::ViewContext {
            revision: self.view_revision,
            rule_profile: if self.page == Page::Rules {
                self.rule_state
                    .document
                    .as_ref()
                    .map(|doc| doc.profile_id.clone())
                    .or_else(|| self.settings.active_profile.clone())
            } else {
                None
            },
            active_profile: self.settings.active_profile.clone(),
            protected: self.settings.claude_protection.is_some(),
            load_rule_library: !self.rule_library.loaded,
            editing_rules: self.rule_state.dirty() || self.rule_state.has_editor(),
        };
        Task::perform(
            execute(
                engine,
                action,
                scope,
                self.visible,
                context,
                self.presentation_language,
            ),
            |reply| Message::Finished(Box::new(reply)),
        )
    }

    fn reset_network_results(&mut self) {
        self.clear_network_test();
        self.cancel_delay_checks();
        self.node_delays.clear();
        self.proxy_order.get_mut().clear();
        self.cancel_site_checks();
        self.overview.invalidate();
        self.site_results.clear();
        self.reset_site_filters();
        self.claude.close();
        self.claude.reports = Default::default();
        self.claude.status = claude_view::Status::NetworkChanged;
    }

    fn clear_network_test(&mut self) {
        self.network_test_generation = self.network_test_generation.wrapping_add(1);
        if let Some(task) = self.network_test_task.take() {
            task.abort();
        }
        self.probing = false;
        self.test_results.clear();
        self.network_codes.clear();
        self.network_result = None;
    }

    fn set_network_result(&mut self, result: NetworkResult) {
        self.test_results = result.lines(self.presentation_language);
        self.network_codes = result.codes();
        self.network_result = Some(result);
    }

    fn refresh_network_result(&mut self) {
        if let Some(result) = &self.network_result {
            self.test_results = result.lines(self.presentation_language);
        }
    }

    fn tray_activity(&self) -> (bool, bool, bool, bool) {
        let starting = self.core_starting();
        let reloading = self.core_reloading();
        let protected =
            self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some();
        let error = self.core_failure.is_some()
            || matches!(
                self.snapshot.core_recovery,
                Some(CoreRecoveryStatus::Failed(_))
            )
            || self.ready_to_retry()
            || self.protection_health().state == peko_client_core::protection::status::State::Error
            || !self.network_watch.notice(Some(&self.settings)).is_empty();
        (starting, reloading, protected, error)
    }

    fn sync_tray_activity(&self) {
        if let Some(tray) = &self.tray {
            let (starting, reloading, protected, error) = self.tray_activity();
            tray.set_activity(starting, reloading, protected, error);
            tray.set_saved_proxy(self.settings.proxy_selection());
        }
    }

    #[cfg(target_os = "macos")]
    fn brand_status(&self) -> peko::icons::Status {
        let (starting, reloading, protected, error) = self.tray_activity();
        peko::icons::status_from_state(
            self.snapshot.running,
            starting,
            reloading,
            self.snapshot.tun,
            protected,
            error,
        )
    }

    #[cfg(target_os = "macos")]
    fn tray_visual(&self) -> peko::icons::TrayVisual {
        let (starting, reloading, protected, error) = self.tray_activity();
        peko::icons::tray_visual_from_state(
            self.snapshot.running,
            starting,
            reloading,
            self.snapshot.system_proxy,
            self.snapshot.tun,
            self.snapshot.pac,
            protected,
            error,
        )
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        let startup_source = match &message {
            Message::ShowWindow(_) => "show_window",
            Message::Tray(_) => "tray_command",
            Message::CoreReady(_) => "core_ready",
            Message::Window((_, desktop_runtime::window::Event::Focused)) => "window_focused",
            Message::Window((_, desktop_runtime::window::Event::CloseRequested)) => "window_close",
            Message::Window((_, desktop_runtime::window::Event::Opened { .. })) => "window_opened",
            Message::Finished(_) => "backend_reply",
            _ => "tick",
        };
        let notice_revision = self.notice_revision;
        #[cfg(target_os = "macos")]
        let pump = matches!(
            &message,
            Message::Tick | Message::Window((_, desktop_runtime::window::Event::Opened { .. }))
        ) || (self.tray.is_some() && matches!(&message, Message::Finished(_)));
        // UNUserNotificationCenter needs the app event loop to be active.
        // An opened-window event or the first background tick proves it is.
        let prepare_notifications = !self.notification_prepared
            && matches!(
                &message,
                Message::Tick | Message::Window((_, desktop_runtime::window::Event::Opened { .. }))
            );
        let observe_network = matches!(
            &message,
            Message::Tick | Message::Finished(_) | Message::ShowWindow(_)
        );
        let task = self.update_message(message);
        self.sync_tray_activity();
        #[cfg(target_os = "macos")]
        let (dock_status, tray_visual_changed) = {
            let next = self.brand_status();
            let changed = self.last_mac_dock_status != Some(next);
            if changed {
                self.last_mac_dock_status = Some(next);
            }
            let next_visual = self.tray_visual();
            let visual_changed = self.last_mac_tray_visual != Some(next_visual);
            if visual_changed {
                self.last_mac_tray_visual = Some(next_visual);
            }
            (
                (changed && !pump).then_some(next),
                visual_changed && !pump && self.tray.is_some(),
            )
        };
        self.trace_startup(startup_source);
        let task = if observe_network {
            Task::batch([task, self.observe_network()])
        } else {
            task
        };
        let task = if prepare_notifications {
            Task::batch([task, self.prepare_notifications()])
        } else {
            task
        };
        let task = self.schedule_notice(notice_revision, task);
        #[cfg(target_os = "macos")]
        if pump {
            let status = self.brand_status();
            self.last_mac_dock_status = Some(status);
            self.last_mac_tray_visual = Some(self.tray_visual());
            return Task::batch([
                task,
                desktop_runtime::native::call(move |_| {
                    tray::pump();
                    mac_desktop::sync_dock_icon(status);
                    Message::MacTrayPumped(mac_desktop::pump())
                }),
            ]);
        }
        #[cfg(target_os = "macos")]
        if dock_status.is_some() || tray_visual_changed {
            return Task::batch([
                task,
                desktop_runtime::native::call(move |_| {
                    if tray_visual_changed {
                        tray::pump();
                    }
                    if let Some(status) = dock_status {
                        mac_desktop::sync_dock_icon(status);
                    }
                })
                .discard(),
            ]);
        }
        task
    }

    fn update_message(&mut self, message: Message) -> Task<Message> {
        if let Some(task) = self.desktop_message(&message) {
            return task;
        }
        match message {
            Message::Noop => {}
            Message::ProfileExtensionReply(session, reply) => {
                return self.profile_extension_reply(session, reply);
            }
            Message::LoadBalanceReply(reply) => {
                return self.handle_lb_reply(*reply);
            }
            Message::Key(_)
            | Message::SystemTheme(_)
            | Message::Appearance(_)
            | Message::TextScale(_)
            | Message::HardwareAcceleration(_)
            | Message::TraySpeed(_)
            | Message::TraySpeedHideIcon(_)
            | Message::Confirm
            | Message::CancelConfirm
            | Message::ConnectionDetail(_)
            | Message::ConnectionResolved(..)
            | Message::ConnectionDiagnosticLoaded(..)
            | Message::LogLevel(_)
            | Message::LogDetail(_)
            | Message::CloseLogDetail
            | Message::CloseConnectionDetail
            | Message::Copy(_)
            | Message::ExportLogs
            | Message::ExportCancelled
            | Message::LogsExported(_)
            | Message::ExportDiagnostics(_)
            | Message::DiagnosticsExported(_)
            | Message::ReportIssue(_)
            | Message::IssueOpened(_)
            | Message::EditProfile(_)
            | Message::EditName(_)
            | Message::EditSource(_)
            | Message::EditAgeKey(_)
            | Message::ClearAgeKey(_)
            | Message::SaveProfileEdit
            | Message::CloseProfileEdit
            | Message::ImportProfile
            | Message::ImportDialog(_)
            | Message::AccentDialog(_)
            | Message::PickFile(_)
            | Message::PickTheme
            | Message::PickBackup(_)
            | Message::FilePicked(..)
            | Message::ThemeInstalled(..) => {}
            Message::ApplicationRules(event) => return self.application_rules_event(event),
            Message::ApplicationRulesLoaded(request, result) => {
                self.finish_application_rules_read(request, result)
            }
            Message::ApplicationRulesOverridePrependCount(request, count) => {
                if self.application_rules.request == request {
                    self.application_rules.override_prepend_rules_count = count;
                }
            }
            Message::RunningProcessesLoaded(request, result) => {
                self.finish_running_processes_read(request, result)
            }
            Message::ConnectionRouteApp(process) => return self.route_connection_app(process),
            Message::ProxySubFilter(filter) => {
                self.proxy_sub_filter = filter;
                self.list_offset = 0;
                self.proxy_order.get_mut().clear();
            }
            Message::ApplicationRulesSaved(generation, result) => {
                return self.finish_application_rules_save(generation, result);
            }
            Message::ApplicationCapture(event) => return self.application_capture_event(event),
            Message::ApplicationCaptureLoaded(request, result) => {
                self.finish_application_capture_read(request, result)
            }
            Message::ApplicationCaptureSaved(generation, result) => {
                return self.finish_application_capture_save(generation, result);
            }
            Message::Claude(event) => return self.claude_event(event),
            #[cfg(target_os = "macos")]
            Message::MacTrayPumped(result) => match result {
                Ok(events) => {
                    self.mac_reopen_ready = true;
                    if events.quit && !self.exiting {
                        return self.request_exit();
                    }
                    if events.reopen && !self.exiting {
                        self.startup_trace.record(
                            "show_requested",
                            serde_json::json!({"source":"macos_reopen"}),
                        );
                        return desktop_runtime::window::latest().map(Message::ShowWindow);
                    }
                }
                Err(error) => {
                    let source = error.message(Language::SimplifiedChinese);
                    if self.notice != source {
                        let language = self.presentation_language;
                        eprintln!(
                            "{}",
                            messages::dock_reopen_unavailable(language, error.message(language))
                        );
                        self.show_notice(source.into(), true);
                    }
                }
            },
            Message::DismissNotice => {
                if self.notice_update_failure {
                    if !self.acknowledge_update_failure() {
                        return Task::none();
                    }
                    if self.updates.failure == self.pending_update_failure {
                        self.updates.failure = None;
                    }
                    self.pending_update_failure = None;
                }
                self.dismiss_notice();
                self.restore_update_failure();
            }
            Message::UnreachableRecovered(generation, result) => {
                if generation != self.delay_generation || self.recovery_aborter.take().is_none() {
                    return Task::none();
                }
                match result {
                    Ok(Some(message)) => {
                        self.update_unreachable_notice(message);
                    }
                    Ok(None) => {
                        if self.notice_visible && self.notice_network_recovery {
                            self.dismiss_notice();
                            self.restore_update_failure();
                        }
                    }
                    Err(error) => self.update_unreachable_notice(format!("节点复测失败：{error}")),
                }
                return self.dispatch(Action::Refresh);
            }
            Message::NoticeExpired(revision) => {
                if revision == self.notice_revision && !self.error {
                    self.dismiss_notice();
                }
            }
            Message::SystemNotification => {
                if self.notification_busy || self.notification_checking || self.exiting {
                    return Task::none();
                }
                self.notification_busy = true;
                let language = self.presentation_language;
                return Task::perform(
                    async move {
                        match platform::notification::show("Peko", test_notification_text(language))
                            .await
                        {
                            Err(error)
                                if error.is::<platform::notification::PermissionDenied>() =>
                            {
                                Message::NotificationPermissionDenied
                            }
                            result => Message::NotificationFinished(
                                result.map_err(|error| format!("{error:#}")),
                            ),
                        }
                    },
                    |message| message,
                );
            }
            Message::NotificationPrepared(result) => {
                self.notification_checking = false;
                match result {
                    Ok(state) => {
                        self.notification_guide_pending = !state.allowed
                            && (state.offer_settings || self.notification_guide_pending);
                        if state.allowed
                            && self.confirmation.as_ref().is_some_and(|c| {
                                matches!(&c.pending, desktop_view::Pending::NotificationSettings)
                            })
                        {
                            self.confirmation = None;
                        }
                    }
                    Err(error) => self.show_notice(format!("通知权限检查失败：{error}"), true),
                }
                self.offer_notification_settings();
            }
            Message::NotificationPermissionDenied => {
                self.notification_busy = false;
                self.notification_guide_pending = true;
                self.offer_notification_settings();
            }
            Message::NotificationSettingsOpened(result) => match result {
                Ok(()) => {
                    self.show_notice("已打开系统通知设置，请允许 Peko 发送通知。".into(), false)
                }
                Err(error) => self.show_notice(format!("通知设置打开失败：{error}"), true),
            },
            Message::NotificationFinished(result) => {
                self.notification_busy = false;
                if let Err(error) = result {
                    self.show_notice(format!("系统通知失败：{error}"), true);
                }
            }
            Message::RestartCore => {
                if !self.ready_to_retry() {
                    return Task::none();
                }
                self.core_stopped_by_user = false;
                self.queued_actions
                    .retain(|action| !matches!(action, Action::RequestDiagnostics { .. }));
                self.update_connection_session(false, false, false);
                self.dismiss_notice();
                self.restore_update_failure();
                if self.engine.is_some() && !self.backend_remote {
                    return self.dispatch(Action::Start);
                }
                self.cancel_delay_checks();
                self.cancel_site_checks();
                self.network_watch.transition(true);
                self.busy = true;
                self.working = true;
                self.core_activity = CoreActivity::Starting;
                return Task::perform(
                    async {
                        initialize_engine()
                            .await
                            .map_err(|error| format!("初始化失败：{error:#}"))
                    },
                    Message::CoreReady,
                );
            }
            Message::CoreReady(result) => {
                self.network_watch.transition(false);
                self.busy = false;
                self.working = false;
                self.working_action.clear();
                self.core_activity = CoreActivity::Idle;
                self.geo_updating = false;
                if self.exiting {
                    return Task::none();
                }
                match result {
                    Ok(handle) => {
                        let engine = handle.0;
                        // Initialization completed outside the GUI thread. A newly
                        // initialized engine has no running process yet.
                        if let Ok(engine) = engine.try_lock() {
                            self.backend_remote = engine.is_remote();
                            self.view_revision = engine.view_revision();
                            if self.settings.update_prereleases
                                != engine.settings.update_prereleases
                            {
                                self.updates.reset_channel();
                            }
                            self.settings = engine.settings.clone();
                            for queued in &self.queued_actions {
                                queued.preview_appearance(&mut self.settings);
                            }
                            self.application_rules.loopback_ingress_supported =
                                engine.loopback_ingress_supported();
                            self.application_rules.override_prepend_rules_count =
                                application_rules_view::active_override_prepend_count(&engine);
                            self.presentation_language = self.settings.language.resolve_desktop();
                            if let Some(tray) = &self.tray {
                                tray.update(&self.snapshot, self.presentation_language);
                                tray.speed(
                                    &self.snapshot,
                                    self.settings.tray_speed,
                                    self.settings.tray_speed_hide_icon,
                                );
                            }
                            self.refresh_network_result();
                            if !self.rule_state.dirty() && !self.rule_state.has_editor() {
                                self.rule_state = rules_view::State {
                                    geo_source: self.settings.geo_source,
                                    ..Default::default()
                                };
                            } else {
                                self.rule_state.set_geo_source(self.settings.geo_source);
                            }
                            self.profiles = engine.profiles.clone();
                            self.geo_status = engine.geo_manifest.display_status();
                            self.mixed_port = self.settings.mixed_port.to_string();
                            self.interval_input = self.settings.delay_interval_minutes.to_string();
                            self.subscription_interval_input = self
                                .settings
                                .subscription_update_interval_minutes
                                .to_string();
                            self.update_interval_input =
                                self.settings.update_check_interval_minutes.to_string();
                            self.geo_interval_input =
                                self.settings.geo_update_interval_minutes.to_string();
                            self.pac_interval_input =
                                self.settings.pac_update_interval_minutes.to_string();
                            self.backup_webdav_url_input = self.settings.webdav_backup_url.clone();
                            self.node_sort = self.settings.node_sort;
                        }
                        self.update_connection_session(false, false, false);
                        self.engine = Some(engine);
                        let start = self.dispatch(Action::Start);
                        if self.page == Page::Doctor && !self.doctor.busy && !self.doctor.fixing {
                            return Task::batch([start, self.run_doctor()]);
                        }
                        if self.page == Page::Traffic && !self.traffic.busy {
                            return Task::batch([start, self.refresh_traffic()]);
                        }
                        return start;
                    }
                    Err(error) => {
                        self.core_failure = Some(error.clone());
                        self.show_critical(error);
                        return self.auto_check_update();
                    }
                }
            }
            Message::CheckUpdate => return self.check_update(false),
            Message::UpdateChecked(id, result) => {
                if id == self.updates.check_id && self.updates.checking {
                    match &result {
                        Err(reason) => {
                            let previous = self.notice_revision;
                            self.show_update_check_failure(reason.clone());
                            self.update_check_notice_revision =
                                (self.notice_revision != previous).then_some(self.notice_revision);
                        }
                        Ok(_) => {
                            if self
                                .update_check_notice_revision
                                .take()
                                .is_some_and(|revision| {
                                    self.notice_visible && self.notice_revision == revision
                                })
                            {
                                self.dismiss_notice();
                            }
                        }
                    }
                    self.updates.finish_check(result);
                }
            }
            Message::InstallUpdate => {
                if self.exiting
                    || self.settings.claude_protection.is_some()
                    || self.claude.protection_pending.is_some()
                    || self.updates.busy()
                    || self.updates.checking
                {
                    return Task::none();
                }
                let Some(available) = self.updates.available.clone() else {
                    return Task::none();
                };
                if available.package_manager.is_some() {
                    return Task::none();
                }
                if available.preview {
                    if !self.settings.update_prereleases {
                        return Task::none();
                    }
                    let language = self.presentation_language;
                    let title = messages::install_prerelease_title(language, &available.version);
                    let task = self.ask(
                        &title,
                        language.text(
                            update::channel::PRERELEASE_WARNING,
                            "Pre-releases may contain undiscovered bugs that cause crashes, network problems or configuration incompatibilities. Back up your configuration before installing.",
                        ).into(),
                        messages::install_prerelease_continue(language),
                        desktop_view::Pending::InstallUpdate(available.version),
                    );
                    self.confirmation.as_mut().unwrap().ready_at =
                        Some(std::time::Instant::now() + update::channel::PRERELEASE_WAIT);
                    return task;
                }
                return self.update(Message::InstallUpdateConfirmed(available.version));
            }
            Message::InstallUpdateConfirmed(version) => {
                if self.exiting
                    || self.settings.claude_protection.is_some()
                    || self.claude.protection_pending.is_some()
                    || self.updates.busy()
                    || self.updates.checking
                {
                    return Task::none();
                }
                let Some(available) = self.updates.available.clone() else {
                    return Task::none();
                };
                if available.version != version
                    || (available.preview && !self.settings.update_prereleases)
                {
                    return Task::none();
                }
                if let Err(error) = update::ensure_installable() {
                    self.fail_update(error.to_string());
                    return Task::none();
                }
                if let Some(download) = self.updates.cached_for(&available.version) {
                    return self.install_download(download);
                }
                let (id, registration) = self.updates.begin_download(
                    available
                        .package
                        .as_ref()
                        .map_or(1, |package| package.asset.size),
                );
                let port = self
                    .snapshot
                    .running
                    .then_some(self.settings.download_ports());
                let download_api = peko::api::Api::new(&self.settings).ok();
                return Task::run(
                    desktop_runtime::stream::channel(8, async move |output| {
                        let (sender, mut progress) = tokio::sync::mpsc::channel(4);
                        let download = futures_util::future::Abortable::new(
                            update::download(available, port, download_api, move |value| {
                                let _ = sender.try_send(value);
                            }),
                            registration,
                        );
                        tokio::pin!(download);
                        let downloaded = loop {
                            tokio::select! {
                                result = &mut download => break result,
                                Some(value) = progress.recv() => { let _ = output.send(Message::UpdateProgress(id, value)).await; }
                            }
                        };
                        if let Ok(result) = downloaded {
                            let result = Arc::new(std::sync::Mutex::new(Some(
                                result.map_err(|error| error.to_string()),
                            )));
                            let _ = output.send(Message::UpdateDownloaded(id, result)).await;
                        }
                    }),
                    |message| message,
                );
            }
            Message::CancelUpdateDownload => {
                self.updates.cancel_download();
            }
            Message::UpdateProgress(id, progress) => {
                if self.updates.accepts_download(id) {
                    self.updates.progress = Some(progress);
                }
            }
            Message::UpdateDownloaded(id, result) => {
                let result = result.lock().expect("download result lock").take();
                // A canceled or superseded result is dropped here, including its
                // temporary directory. Installation starts only after this check.
                if !self.updates.finish_download(id) {
                    return Task::none();
                }
                match result {
                    Some(Ok(downloaded)) => {
                        return self.install_download(Arc::new(downloaded));
                    }
                    Some(Err(reason)) => self.fail_update(reason),
                    None => return Task::none(),
                }
            }
            Message::UpdateHandoff(result) => {
                self.updates.install_pending = false;
                match result {
                    Ok(directory) => {
                        let shutdown = directory.requires_shutdown();
                        self.updates.installing = Some(directory);
                        if shutdown {
                            return self.exit();
                        }
                    }
                    Err(reason) => self.fail_update(reason),
                }
            }
            Message::OpenGuide | Message::OpenRelease | Message::OpenWebsite => {
                let (url, failure) = match message {
                    Message::OpenGuide => (
                        peko_client_core::support::gui_guide_url(self.presentation_language)
                            .to_owned(),
                        self.presentation_language
                            .text("无法打开官网使用指南", "Could not open the user guide"),
                    ),
                    Message::OpenWebsite => (
                        peko_client_core::support::website_url(self.presentation_language)
                            .to_owned(),
                        self.presentation_language
                            .text("无法打开官网", "Could not open the website"),
                    ),
                    _ => (
                        self.update_check_notice
                            .as_ref()
                            .filter(|_| self.notice_visible)
                            .and_then(|notice| notice.release_url().map(str::to_owned))
                            .or_else(|| {
                                self.updates
                                    .available
                                    .as_ref()
                                    .map(|update| update.url.clone())
                            })
                            .unwrap_or_else(|| update::RELEASES_URL.to_owned()),
                        "无法打开 Release 页面",
                    ),
                };
                return Task::perform(
                    async move {
                        match tokio::task::spawn_blocking(move || platform::open_url(&url)).await {
                            Ok(result) => result.map_err(|error| error.to_string()),
                            Err(error) => Err(error.to_string()),
                        }
                    },
                    move |result| Message::ExternalPageOpened(failure, result),
                );
            }
            Message::ExternalPageOpened(failure, result) => {
                if let Err(error) = result {
                    self.show_notice(format!("{failure}：{error}"), true);
                }
            }
            Message::Navigate(page) => {
                if page != Page::ApplicationProxy
                    && self.page != page
                    && self.application_rules.editor.is_some()
                {
                    return self
                        .leave_application_rules(application_rules_view::Leave::Navigate(page));
                }
                if page != Page::Settings
                    && page != Page::ApplicationProxy
                    && self.application_capture.editor.is_some()
                {
                    return self.leave_application_capture(
                        application_capture_view::Leave::Navigate(page),
                    );
                }
                let close_extension = if page == Page::Profiles {
                    Task::none()
                } else {
                    self.close_profile_extension()
                };
                if self.page == Page::Tests && page != Page::Tests {
                    self.clear_network_test();
                }
                if self.page == Page::Home && page != Page::Home && self.overview.busy() {
                    self.overview.invalidate();
                }
                if self.page == Page::Claude && page != Page::Claude {
                    self.claude.close();
                }
                if self.page == Page::Rules
                    && page != Page::Rules
                    && !self.rule_state.dirty()
                    && !self.rule_state.has_editor()
                {
                    self.rule_state.release_document();
                }
                self.fake_ip_editor = false;
                self.fake_ip_input.clear();
                self.fake_ip_error.clear();
                if page == Page::Rules && self.page != Page::Rules {
                    self.rule_library.loaded = false;
                }
                self.page = page;
                self.group_expansion.clear();
                self.group_offsets.clear();
                self.log_detail = None;
                self.invalidate_connection_view();
                self.connection_diagnostics.view = request_diagnostics::View::Live;
                self.query.clear();
                self.list_offset = 0;
                self.snapshot.retain_scope(page.scope());
                self.proxy_order.get_mut().clear();
                *self.connection_order.get_mut() = None;
                self.site_detail = None;
                if page == Page::Rules {
                    if let Some(doc) = &self.rule_state.document {
                        let id = doc.profile_id.clone();
                        return Task::batch([
                            close_extension,
                            self.dispatch_scope(Action::LoadRules(id), Scope::Rules),
                        ]);
                    }
                    if let Some(id) = self.settings.active_profile.clone() {
                        return Task::batch([
                            close_extension,
                            self.dispatch_scope(Action::LoadRules(id), Scope::Rules),
                        ]);
                    }
                }
                let refresh = self.dispatch(Action::Refresh);
                if page == Page::ApplicationProxy {
                    return Task::batch([
                        close_extension,
                        refresh,
                        self.open_application_rules_page(),
                    ]);
                }
                if page == Page::Settings {
                    return Task::batch([
                        close_extension,
                        refresh,
                        self.pac_request(peko::control::Command::PacStatus),
                    ]);
                }
                if page == Page::Plugins {
                    let mut tasks = vec![close_extension, refresh, self.reload_managed_plugins()];
                    if !self.browser_extension.loaded && !self.browser_extension.busy {
                        tasks.push(self.refresh_browser_extension_status());
                    }
                    if !self.plugins.store_loaded
                        && !self.plugins.store_busy
                        && self.settings.claude_protection.is_none()
                        && self.claude.protection_pending.is_none()
                    {
                        tasks.push(self.refresh_plugin_store());
                    }
                    return Task::batch(tasks);
                }
                if page == Page::Tests && self.pac_settings.open {
                    return Task::batch([
                        close_extension,
                        refresh,
                        self.pac_request(peko::control::Command::PacStatus),
                    ]);
                }
                if page != Page::Traffic {
                    self.traffic.detail = None;
                }
                if page == Page::Doctor
                    && self.engine.is_some()
                    && !self.doctor.busy
                    && !self.doctor.fixing
                    && (self.doctor.report.is_none()
                        || self.doctor.report_language != Some(self.presentation_language))
                {
                    return Task::batch([close_extension, refresh, self.run_doctor()]);
                }
                if page == Page::Traffic && self.engine.is_some() && !self.traffic.busy {
                    return Task::batch([close_extension, refresh, self.refresh_traffic()]);
                }
                return Task::batch([close_extension, refresh]);
            }
            Message::Query(value) => {
                if self.page == Page::Connections && !self.live_connection_view() {
                    return self.set_connection_records_query(value);
                }
                if self.page == Page::Rules {
                    self.rule_state.clear_selection();
                }
                self.query = value;
                self.group_offsets.clear();
                self.list_offset = 0;
                self.proxy_order.get_mut().clear();
                *self.connection_order.get_mut() = None;
                self.site_detail = None;
            }
            Message::ConnectionRecordsLoaded(generation, result) => {
                self.accept_connection_records(generation, result);
            }
            Message::ConnectionSort(field) => {
                self.connection_sort.toggle(field);
                *self.connection_order.get_mut() = None;
                self.list_offset = 0;
            }
            Message::NodeSort(mode) => {
                self.node_sort = mode;
                self.group_offsets.clear();
                self.proxy_order.get_mut().clear();
                return self.dispatch(Action::NodeSort(mode));
            }
            Message::GroupPagination(paginated) => {
                self.list_offset = 0;
                self.proxy_order.get_mut().clear();
                return self.dispatch(Action::GroupPagination(paginated));
            }
            Message::ProfilePagination(paginated) => {
                self.list_offset = 0;
                return self.dispatch(Action::ProfilePagination(paginated));
            }
            Message::SiteCategory(category) => {
                self.site_category = category;
                self.site_show_results = true;
                self.list_offset = 0;
                self.site_detail = None;
            }
            Message::SiteStatus(status) => {
                self.site_status = status;
                self.list_offset = 0;
                self.site_detail = None;
            }
            Message::SiteRegion(region) => {
                self.site_region = region;
                self.list_offset = 0;
                self.site_detail = None;
            }
            Message::SiteSummaryFilter(category, status) => {
                self.reset_site_filters();
                self.list_offset = 0;
                self.query.clear();
                self.site_category = category;
                self.site_status = status;
                self.site_show_results = true;
            }
            Message::SiteResetFilters => {
                let category = self.site_category;
                self.reset_site_filters();
                self.site_category = category;
                self.list_offset = 0;
                self.query.clear();
            }
            Message::SiteDetail(index) => {
                self.site_detail = if self.site_detail == Some(index) {
                    None
                } else {
                    Some(index)
                };
            }
            Message::SiteReport => {
                self.reset_site_filters();
                self.query.clear();
                self.list_offset = 0;
                self.site_show_results = false;
            }
            Message::ListPage(offset) => {
                self.list_offset = offset;
            }
            Message::ProfileName(value) => self.profile_name = value,
            Message::ProfileSource(value) => self.profile_source = value,
            Message::ProfileAgeKey(value) => self.profile_age_key = value,
            Message::MixedPort(value) => self.mixed_port = value,
            Message::Rules(event) => return self.update_rules(event),
            Message::WindowWidth(value) => {
                self.window_width = value;
                return self.schedule_window_size();
            }
            Message::WindowHeight(value) => {
                self.window_height = value;
                return self.schedule_window_size();
            }
            Message::ResetWindowSize => {
                self.window_width = format!("{:.0}", DEFAULT_WINDOW_SIZE.width);
                self.window_height = format!("{:.0}", DEFAULT_WINDOW_SIZE.height);
                self.size_revision = self.size_revision.wrapping_add(1);
                self.size_pending = true;
                return Task::done(Message::ApplyWindowSize(
                    self.size_revision,
                    DEFAULT_WINDOW_SIZE,
                ));
            }
            Message::ApplyWindowSize(revision, size) => {
                if revision == self.size_revision {
                    return desktop_runtime::window::latest().then(move |id| match id {
                        Some(id) => desktop_runtime::window::fit_size(id, size)
                            .map(move |size| Message::ResizeWindow(revision, size, Some(id))),
                        None => Task::done(Message::ResizeWindow(revision, size, None)),
                    });
                }
            }
            Message::ResizeWindow(revision, size, Some(id)) => {
                if revision == self.size_revision {
                    self.size_pending = true;
                    self.window_width = format!("{:.0}", size.width);
                    self.window_height = format!("{:.0}", size.height);
                    self.window_state_revision = self.window_state_revision.wrapping_add(1);
                    if let Some(handle) = self.window_state_debounce.take() {
                        handle.abort();
                    }
                    // Drop provisional DPI-dependent limits before requesting
                    // a resize. Winit applies the request asynchronously; keep
                    // old native events out of the saved state until confirmed.
                    return desktop_runtime::window::set_min_size(id, None)
                        .chain(desktop_runtime::window::maximize(id, false))
                        .chain(desktop_runtime::window::resize(id, size))
                        .chain(verify_window_size(revision, size, id, 0));
                }
            }
            Message::ResizeWindow(revision, _, None) => {
                if revision == self.size_revision {
                    self.size_pending = false;
                }
            }
            Message::VerifyWindowSize(revision, size, id, attempt) => {
                if revision == self.size_revision && self.size_pending && !self.exiting {
                    return read_window_state(id).map(move |(actual, maximized, minimized)| {
                        Message::WindowSizeConfirmed(
                            revision, size, id, attempt, actual, maximized, minimized,
                        )
                    });
                }
                if !self.size_pending && !self.exiting {
                    return desktop_runtime::window::set_min_size(id, Some(MIN_WINDOW_SIZE));
                }
            }
            Message::RetryWindowSize(revision, size, id, attempt) => {
                if revision == self.size_revision && self.size_pending && !self.exiting {
                    return desktop_runtime::window::resize(id, size)
                        .chain(verify_window_size(revision, size, id, attempt));
                }
                if !self.size_pending && !self.exiting {
                    return desktop_runtime::window::set_min_size(id, Some(MIN_WINDOW_SIZE));
                }
            }
            Message::WindowSizeConfirmed(
                revision,
                size,
                id,
                attempt,
                actual,
                maximized,
                minimized,
            ) => {
                if revision != self.size_revision || !self.size_pending || self.exiting {
                    if !self.size_pending && !self.exiting {
                        return desktop_runtime::window::set_min_size(id, Some(MIN_WINDOW_SIZE));
                    }
                    return Task::none();
                }
                if !window_size_matches(size, actual) && attempt < 2 {
                    // A stale scale can map the request to the unchanged physical
                    // size, producing no Resized event. First request a distinct
                    // size to refresh the viewport, then apply the exact target.
                    let provisional = desktop_runtime::Size::new(
                        if size.width >= 16384.0 {
                            size.width - 2.0
                        } else {
                            size.width + 2.0
                        },
                        size.height,
                    );
                    return desktop_runtime::window::resize(id, provisional).chain(Task::perform(
                        async { tokio::time::sleep(Duration::from_millis(100)).await },
                        move |_| Message::RetryWindowSize(revision, size, id, attempt + 1),
                    ));
                }
                self.size_pending = false;
                self.set_window_size(actual);
                let save = if window_size_matches(size, actual)
                    && self.window_state.capture(actual, maximized, minimized)
                {
                    let state = self.window_state.clone();
                    Task::perform(
                        async move { state.save().await.map_err(|error| format!("{error:#}")) },
                        Message::WindowStateSaved,
                    )
                } else {
                    Task::none()
                };
                return Task::batch([
                    desktop_runtime::window::set_min_size(id, Some(MIN_WINDOW_SIZE)),
                    save,
                ]);
            }
            Message::ReadWindowSize(Some(id)) => {
                return desktop_runtime::window::size(id).map(Message::WindowSize);
            }
            Message::ReadWindowSize(None) => {}
            Message::WindowSize(size) => self.set_window_size(size),
            Message::CaptureWindowState(revision, id) => {
                if revision == self.window_state_revision && !self.exiting {
                    self.window_state_debounce = None;
                    return read_window_state(id).map(move |(size, maximized, minimized)| {
                        Message::WindowStateCaptured(revision, size, maximized, minimized)
                    });
                }
            }
            Message::WindowStateCaptured(revision, size, maximized, minimized) => {
                if revision == self.window_state_revision
                    && !self.size_pending
                    && !self.exiting
                    && self.window_state.capture(size, maximized, minimized)
                {
                    let state = self.window_state.clone();
                    return Task::perform(
                        async move { state.save().await.map_err(|error| format!("{error:#}")) },
                        Message::WindowStateSaved,
                    );
                }
            }
            Message::WindowStateSaved(result) => {
                if let Err(error) = result {
                    self.show_notice(format!("无法保存窗口状态：{error}"), true);
                }
            }
            Message::Window((
                id,
                desktop_runtime::window::Event::Opened {
                    preserve_native_state,
                },
            )) => {
                self.window_opening = false;
                if preserve_native_state {
                    self.size_pending = false;
                    return Task::none();
                }
                self.size_revision = self.size_revision.wrapping_add(1);
                return self.update(Message::ResizeWindow(
                    self.size_revision,
                    self.window_state.size(),
                    Some(id),
                ));
            }
            Message::Window((id, desktop_runtime::window::Event::Rescaled)) => {
                if self.size_pending {
                    return Task::none();
                }
                return desktop_runtime::window::set_min_size(id, Some(MIN_WINDOW_SIZE))
                    .chain(desktop_runtime::window::size(id).map(Message::WindowSize));
            }
            Message::Window((id, desktop_runtime::window::Event::Resized(size))) => {
                // A resize event can belong to an older native request. It must
                // not cancel a newer input edit or Restore Default command.
                self.set_window_size(size);
                // X11 can update WM_NORMAL_HINTS again while delivering the
                // final resize after a DPI change. Apply limits after that event.
                return Task::batch([
                    if self.size_pending {
                        Task::none()
                    } else {
                        desktop_runtime::window::set_min_size(id, Some(MIN_WINDOW_SIZE))
                    },
                    self.schedule_window_state(id),
                ]);
            }
            Message::TestUrl(value) => self.test_url = value,
            Message::Action(Action::DeleteProfile(id)) => {
                return self.confirm_delete(id);
            }
            Message::SavePorts => match self.mixed_port.trim().parse::<u16>() {
                Ok(mixed_port) if mixed_port != 0 => {
                    return self.dispatch(Action::SavePorts(mixed_port));
                }
                _ => {
                    self.show_notice("端口必须为 1–65535 的整数".into(), true);
                }
            },
            Message::UpdateGeo => {
                if self.settings.claude_protection.is_some()
                    || self.claude.protection_pending.is_some()
                {
                    return Task::none();
                }
                if self.geo_updating
                    || self.busy
                    || self.exiting
                    || self.updates.install_pending
                    || self.updates.installing.is_some()
                {
                    return Task::none();
                }
                let Some(engine) = self.engine.clone() else {
                    return Task::none();
                };
                self.geo_updating = true;
                return Task::perform(
                    async move {
                        let result = Engine::update_geo_shared(&engine)
                            .await
                            .map_err(|error| peko_client_core::geodata::Restore::notice(&error));
                        if let Err((error, _)) = &result {
                            engine.lock().await.record_failure(error);
                        }
                        result
                    },
                    Message::GeoFinished,
                );
            }
            Message::GeoFinished(result) => {
                self.geo_updating = false;
                if self.exiting {
                    return Task::none();
                }
                match result {
                    Ok(()) => {
                        self.reset_network_results();
                        self.show_notice(
                            messages::geo_data_updated(self.presentation_language).into(),
                            false,
                        );
                    }
                    Err((error, true)) => self.show_critical(error),
                    Err((error, false)) => self.show_notice(error, true),
                }
                return self.dispatch(Action::Refresh);
            }
            Message::SetGeoSource(source) => {
                if self.settings.claude_protection.is_some()
                    || self.claude.protection_pending.is_some()
                {
                    return Task::none();
                }
                if self.geo_updating
                    || self.busy
                    || self.exiting
                    || self.updates.install_pending
                    || self.updates.installing.is_some()
                    || self.settings.geo_source == source
                {
                    return Task::none();
                }
                let Some(engine) = self.engine.clone() else {
                    return Task::none();
                };
                self.geo_updating = true;
                return Task::perform(
                    async move {
                        let result = Engine::update_geo_source_shared(&engine, source)
                            .await
                            .map_err(|error| format!("{error:#}"));
                        if let Err(error) = &result {
                            engine.lock().await.record_failure(error);
                        }
                        result
                    },
                    Message::GeoSourceFinished,
                );
            }
            Message::GeoSourceFinished(result) => {
                self.geo_updating = false;
                if self.exiting {
                    return Task::none();
                }
                match result {
                    Ok(()) => {
                        self.reset_network_results();
                        self.show_notice(
                            messages::action_geo_source_switched(self.presentation_language).into(),
                            false,
                        );
                    }
                    Err(error) => self.show_notice(format!("Geo 更新失败：{error}"), true),
                }
                return self.dispatch(Action::Refresh);
            }
            Message::Action(action) => {
                if matches!(
                    action,
                    Action::Import(..)
                        | Action::ImportWithPlugin { .. }
                        | Action::EditProfilePlugin { .. }
                        | Action::UpdateProfile(_)
                ) {
                    return self.dispatch_subscription(action);
                }
                if !matches!(action, Action::UpdateProfile(_)) {
                    self.proxy_order.get_mut().clear();
                }
                if matches!(action, Action::Activate(_)) {
                    self.node_delays.clear();
                }
                return self.dispatch(action);
            }
            Message::ToggleGroup(group) => {
                let expanded = !self.proxy_group_expanded(&group);
                self.group_expansion.insert(group, expanded);
            }
            Message::NodeDelay(node) => {
                if !self.snapshot.running
                    || self.working
                    || self.exiting
                    || self.claude.protection_pending.is_some()
                    || node.is_empty()
                    || self.is_node_testing_direct(&node)
                {
                    return Task::none();
                }
                if self
                    .snapshot
                    .proxies
                    .proxies
                    .get(node.as_str())
                    .is_some_and(|proxy| {
                        matches!(proxy.kind.as_str(), "URLTest" | "Auto" | "Fallback")
                            && !proxy.all.is_empty()
                    })
                {
                    return self.update(Message::GroupDelay(node));
                }
                let Some(engine) = self.engine.clone() else {
                    return Task::none();
                };
                if !self.admit_manual_delay(false) {
                    return Task::none();
                }
                self.testing_nodes.insert(node.clone());
                self.node_delays.remove(&node);
                self.proxy_order.get_mut().clear();
                let label = node.clone();
                let generation = self.delay_generation;
                let (handle, registration) = AbortHandle::new_pair();
                self.node_delay_aborters.insert(node.clone(), handle);
                return Task::perform(
                    async move {
                        Abortable::new(
                            async move {
                                let api = engine.lock().await.api.clone();
                                peko_client_core::runtime::diagnostics::track(
                                    "delay",
                                    false,
                                    api.delay(&node),
                                )
                                .await
                                .map_err(|e| format!("{e:#}"))
                            },
                            registration,
                        )
                        .await
                        .map_err(|_| "测速已取消".into())
                        .and_then(|result| result)
                    },
                    move |result| Message::NodeDelayDone(generation, label.clone(), result),
                );
            }
            Message::NodeDelayDone(generation, node, result) => {
                if generation != self.delay_generation
                    || self.node_delay_aborters.remove(&node).is_none()
                {
                    return Task::none();
                }
                self.testing_nodes.remove(&node);
                self.proxy_order.get_mut().clear();
                let display = self
                    .friendly_proxy_display_name(&node, self.presentation_language)
                    .into_owned();
                match result {
                    Ok(delay) => {
                        self.node_delays.insert(node, delay);
                        let message = if delay == 0 {
                            messages::action_node_delay_failed(self.presentation_language, display)
                        } else {
                            messages::action_node_delay(self.presentation_language, delay, display)
                        };
                        self.show_notice(message, false);
                    }
                    Err(error) => {
                        let message = match self.presentation_language {
                            Language::SimplifiedChinese => format!("{display} 测速失败：{error}"),
                            _ => format!("{display} speed test failed: {error}"),
                        };
                        self.show_notice(message, true);
                    }
                }
            }
            Message::ApplicationRulesTestNodes(scope) => {
                if !self.snapshot.running
                    || self.working
                    || self.exiting
                    || self.claude.protection_pending.is_some()
                {
                    return Task::none();
                }
                let batch_key = format!("app-rules:{scope}");
                if self.testing_target_batches.contains_key(&batch_key) {
                    return Task::none();
                }
                let (names, display_label) = self.collect_application_rules_delay_targets(&scope);
                if names.is_empty() {
                    self.show_notice(
                        messages::action_app_rules_delay_none(self.presentation_language).into(),
                        false,
                    );
                    return Task::none();
                }
                let planned = peko::api::delay_targets_planned(&self.snapshot.proxies, &names);
                if planned.is_empty() {
                    self.show_notice(
                        messages::action_app_rules_delay_none(self.presentation_language).into(),
                        false,
                    );
                    return Task::none();
                }
                let Some(engine) = self.engine.clone() else {
                    return Task::none();
                };
                if !self.admit_manual_delay(true) {
                    return Task::none();
                }
                for node in &planned {
                    self.node_delays.remove(node);
                }
                self.testing_target_batches
                    .insert(batch_key.clone(), planned);
                self.proxy_order.get_mut().clear();
                let generation = self.delay_generation;
                let (handle, registration) = AbortHandle::new_pair();
                self.target_batch_aborters.insert(batch_key.clone(), handle);
                let task_batch_key = batch_key.clone();
                return Task::run(
                    desktop_runtime::stream::channel(32, async move |output| {
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                        let task = Abortable::new(
                            async move {
                                let api = engine.lock().await.api.clone();
                                peko_client_core::runtime::diagnostics::track(
                                    "delay",
                                    false,
                                    api.delay_targets_with(&names, |name, delay| {
                                        let _ = tx.send((name.to_owned(), delay));
                                    }),
                                )
                                .await
                                .map_err(|e| format!("{e:#}"))
                            },
                            registration,
                        );
                        tokio::pin!(task);
                        let outcome = loop {
                            tokio::select! {
                                biased;
                                Some((node, delay)) = rx.recv() => {
                                    let _ = output
                                        .send(Message::ApplicationRulesDelayProgress(
                                            generation,
                                            task_batch_key.clone(),
                                            node,
                                            delay,
                                        ))
                                        .await;
                                }
                                result = &mut task => break result,
                            }
                        };
                        while let Ok((node, delay)) = rx.try_recv() {
                            let _ = output
                                .send(Message::ApplicationRulesDelayProgress(
                                    generation,
                                    task_batch_key.clone(),
                                    node,
                                    delay,
                                ))
                                .await;
                        }
                        let final_result = outcome
                            .map_err(|_| "测速已取消".into())
                            .and_then(|result| result);
                        let _ = output
                            .send(Message::ApplicationRulesDelayDone(
                                generation,
                                task_batch_key,
                                display_label,
                                final_result,
                            ))
                            .await;
                    }),
                    |message| message,
                );
            }
            Message::ApplicationRulesDelayProgress(generation, batch_key, node, delay) => {
                if generation != self.delay_generation {
                    return Task::none();
                }
                let Some(pending) = self.testing_target_batches.get_mut(&batch_key) else {
                    return Task::none();
                };
                pending.remove(&node);
                self.node_delays.insert(node, delay);
                self.proxy_order.get_mut().clear();
            }
            Message::ApplicationRulesDelayDone(generation, batch_key, display_label, result) => {
                if generation != self.delay_generation
                    || self.target_batch_aborters.remove(&batch_key).is_none()
                {
                    return Task::none();
                }
                self.testing_target_batches.remove(&batch_key);
                self.proxy_order.get_mut().clear();
                match result {
                    Ok(delays) => {
                        let total = delays.len();
                        let good = delays.values().filter(|d| **d > 0).count();
                        self.node_delays.extend(delays);
                        self.proxy_order.get_mut().clear();
                        let message = if total == 0 {
                            messages::action_app_rules_delay_none(self.presentation_language).into()
                        } else {
                            messages::action_app_rules_delay_summary(
                                self.presentation_language,
                                good,
                                &display_label,
                                total,
                            )
                        };
                        self.show_notice(message, false);
                    }
                    Err(error) => {
                        let message = messages::action_app_rules_delay_failed(
                            self.presentation_language,
                            &error,
                            &display_label,
                        );
                        self.show_notice(message, true);
                    }
                }
            }
            Message::GroupDelay(group) => {
                if !self.snapshot.running
                    || self.working
                    || self.exiting
                    || self.claude.protection_pending.is_some()
                    || self.testing_groups.contains_key(&group)
                    || self.is_node_testing_direct(&group)
                {
                    return Task::none();
                }
                let Some(engine) = self.engine.clone() else {
                    return Task::none();
                };
                if !self.admit_manual_delay(true) {
                    return Task::none();
                }
                let targets = peko::api::delay_group_targets(&self.snapshot.proxies, &group);
                for node in &targets {
                    self.node_delays.remove(node);
                }
                self.testing_groups.insert(group.clone(), targets);
                self.proxy_order.get_mut().clear();
                let label = group.clone();
                let generation = self.delay_generation;
                let (handle, registration) = AbortHandle::new_pair();
                self.delay_aborters.insert(group.clone(), handle);
                return Task::run(
                    desktop_runtime::stream::channel(32, async move |output| {
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
                        let task = Abortable::new(
                            async move {
                                let api = engine.lock().await.api.clone();
                                peko_client_core::runtime::diagnostics::track(
                                    "delay",
                                    false,
                                    api.delay_group_with(&group, |name, delay| {
                                        let _ = tx.send((name.to_owned(), delay));
                                    }),
                                )
                                .await
                                .map_err(|e| format!("{e:#}"))
                            },
                            registration,
                        );
                        tokio::pin!(task);
                        let outcome = loop {
                            tokio::select! {
                                biased;
                                Some((node, delay)) = rx.recv() => {
                                    let _ = output
                                        .send(Message::GroupDelayProgress(
                                            generation,
                                            label.clone(),
                                            node,
                                            delay,
                                        ))
                                        .await;
                                }
                                result = &mut task => break result,
                            }
                        };
                        while let Ok((node, delay)) = rx.try_recv() {
                            let _ = output
                                .send(Message::GroupDelayProgress(
                                    generation,
                                    label.clone(),
                                    node,
                                    delay,
                                ))
                                .await;
                        }
                        let final_result = outcome
                            .map_err(|_| "测速已取消".into())
                            .and_then(|result| result);
                        let _ = output
                            .send(Message::GroupDelayDone(generation, label, final_result))
                            .await;
                    }),
                    |message| message,
                );
            }
            Message::GroupDelayProgress(generation, group, node, delay) => {
                if generation != self.delay_generation {
                    return Task::none();
                }
                let Some(pending) = self.testing_groups.get_mut(&group) else {
                    return Task::none();
                };
                pending.remove(&node);
                self.node_delays.insert(node, delay);
                self.proxy_order.get_mut().clear();
            }
            Message::GroupDelayDone(generation, group, result) => {
                if generation != self.delay_generation
                    || self.delay_aborters.remove(&group).is_none()
                {
                    return Task::none();
                }
                self.testing_groups.remove(&group);
                self.proxy_order.get_mut().clear();
                let display = self
                    .friendly_proxy_display_name(&group, self.presentation_language)
                    .into_owned();
                match result {
                    Ok(delays) => {
                        let good = delays.values().filter(|d| **d > 0).count();
                        let had_delays = !delays.is_empty();
                        if good == 0 && had_delays {
                            self.show_unreachable_nodes(&display, delays.len());
                        } else {
                            let message = match self.presentation_language {
                                Language::SimplifiedChinese => {
                                    format!("{display}：{good}/{} 个节点可达", delays.len())
                                }
                                _ => {
                                    format!("{display}: {good}/{} nodes reachable", delays.len())
                                }
                            };
                            self.show_notice(message, false);
                        }
                        self.node_delays.extend(delays);
                        self.proxy_order.get_mut().clear();
                        if good == 0
                            && had_delays
                            && self.settings.claude_protection.is_none()
                            && !self.settings.proxy_selection().is_off()
                        {
                            return self.recover_unreachable();
                        }
                    }
                    Err(error) => {
                        let message = match self.presentation_language {
                            Language::SimplifiedChinese => format!("{display} 测速失败：{error}"),
                            _ => format!("{display} speed test failed: {error}"),
                        };
                        self.show_notice(message, true);
                    }
                }
                return self.dispatch(Action::Refresh);
            }

            Message::GroupPage(group, next) => {
                let offset = self.group_offsets.entry(group).or_default();
                *offset = if next {
                    offset.saturating_add(PAGE_SIZE)
                } else {
                    offset.saturating_sub(PAGE_SIZE)
                };
            }
            Message::IntervalInput(value) => self.interval_input = value,
            Message::SubscriptionIntervalInput(value) => self.subscription_interval_input = value,
            Message::UpdateIntervalInput(value) => self.update_interval_input = value,
            Message::GeoIntervalInput(value) => self.geo_interval_input = value,
            Message::PacIntervalInput(value) => self.pac_interval_input = value,
            Message::SaveUpdateInterval => match self.update_interval_input.trim().parse::<u32>() {
                Ok(minutes) if minutes <= 10080 => {
                    return self.dispatch(Action::UpdateInterval(minutes));
                }
                _ => self.show_notice("请输入 0–10080 分钟，0 表示关闭自动检查更新".into(), true),
            },
            Message::SaveGeoInterval => match self.geo_interval_input.trim().parse::<u32>() {
                Ok(minutes)
                    if minutes <= peko_client_core::config::MAX_GEO_UPDATE_INTERVAL_MINUTES =>
                {
                    return self.dispatch(Action::GeoInterval(minutes));
                }
                _ => self.show_notice("请输入 0–43200 分钟，0 表示关闭 Geo 自动更新".into(), true),
            },
            Message::SavePacInterval => match self.pac_interval_input.trim().parse::<u32>() {
                Ok(minutes)
                    if minutes <= peko_client_core::config::MAX_PAC_UPDATE_INTERVAL_MINUTES =>
                {
                    return self.dispatch(Action::PacInterval(minutes));
                }
                _ => self.show_notice("请输入 0–43200 分钟，0 表示关闭 PAC 自动更新".into(), true),
            },
            Message::BackupWebdavUrlInput(value) => self.backup_webdav_url_input = value,
            Message::SaveBackupWebdavUrl => {
                let trimmed = self.backup_webdav_url_input.trim().to_owned();
                let valid = trimmed.len() <= 512
                    && reqwest::Url::parse(&trimmed).is_ok_and(|url| {
                        url.scheme() == "https"
                            && url.host_str().is_some()
                            && url.username().is_empty()
                            && url.password().is_none()
                    });
                if valid {
                    self.backup_webdav_url_input = trimmed.clone();
                    return self.dispatch(Action::BackupWebDavUrl(trimmed));
                }
                self.show_notice(
                    "WebDAV 备份地址需要有效的 HTTPS URL，且不能包含用户名或密码".into(),
                    true,
                );
            }
            Message::SaveSubscriptionInterval => {
                match self.subscription_interval_input.trim().parse::<u32>() {
                    Ok(minutes) if minutes <= 10080 => {
                        return self.dispatch(Action::SubscriptionInterval(minutes));
                    }
                    _ => {
                        self.show_notice("请输入 0–10080 分钟，0 表示关闭订阅自动更新".into(), true)
                    }
                }
            }
            Message::SaveInterval => match self.interval_input.trim().parse::<u32>() {
                Ok(minutes) if minutes <= 1440 => {
                    return self.dispatch(Action::DelayInterval(minutes));
                }
                _ => {
                    self.show_notice("请输入 0–1440 分钟，0 表示关闭定时测速".into(), true);
                }
            },
            Message::FakeIpEditor(open) => {
                self.fake_ip_editor = open;
                self.fake_ip_error.clear();
                if !open {
                    self.fake_ip_input.clear();
                }
            }
            Message::FakeIpInput(value) => {
                self.fake_ip_input = value;
                self.fake_ip_error.clear();
            }
            Message::FakeIpAdd => {
                if !self.settings.dns_override {
                    self.fake_ip_error = "请先开启 DNS 覆盖".into();
                } else {
                    match parse_fake_ip_exclusions(&self.fake_ip_input) {
                        Ok(values) if values.is_empty() => {
                            self.fake_ip_error = "请输入要排除的域名".into();
                        }
                        Ok(values) => {
                            let mut settings = self.settings.clone();
                            match settings.add_fake_ip_exclusions(&values) {
                                Ok(()) => {
                                    self.fake_ip_input.clear();
                                    self.fake_ip_error.clear();
                                    return self.dispatch(Action::FakeIpAdd(values));
                                }
                                Err(error) => self.fake_ip_error = format!("{error:#}"),
                            }
                        }
                        Err(error) => self.fake_ip_error = format!("{error:#}"),
                    }
                }
            }
            Message::FakeIpRemove(domain) => {
                let mut settings = self.settings.clone();
                match settings.remove_fake_ip_exclusion(&domain) {
                    Ok(()) => {
                        self.fake_ip_error.clear();
                        return self.dispatch(Action::FakeIpRemove(domain));
                    }
                    Err(error) => self.fake_ip_error = format!("{error:#}"),
                }
            }
            Message::FakeIpRestoreDefaults => {
                if !self.settings.dns_override {
                    self.fake_ip_error = "请先开启 DNS 覆盖".into();
                } else {
                    self.fake_ip_error.clear();
                    return self.dispatch(Action::FakeIpRestoreDefaults);
                }
            }
            Message::PeriodicDelay => {
                if !self.snapshot.running
                    || self.working
                    || self.periodic_testing
                    || self.backend_remote
                    || self.settings.claude_protection.is_some()
                    || !self.testing_groups.is_empty()
                    || !self.testing_target_batches.is_empty()
                    || !self.testing_nodes.is_empty()
                    || self.exiting
                {
                    return Task::none();
                }
                let Some(engine) = self.engine.clone() else {
                    return Task::none();
                };
                self.periodic_testing = true;
                self.periodic_generation = self.periodic_generation.wrapping_add(1);
                let generation = self.periodic_generation;
                let (handle, registration) = AbortHandle::new_pair();
                self.periodic_aborter = Some(handle);
                return Task::perform(
                    async move {
                        Abortable::new(
                            async move {
                                let api = engine.lock().await.api.clone();
                                peko_client_core::runtime::diagnostics::track(
                                    "delay",
                                    true,
                                    api.delay_all_nodes(),
                                )
                                .await
                                .map_err(|error| format!("{error:#}"))
                            },
                            registration,
                        )
                        .await
                        .map_err(|_| "测速已取消".into())
                        .and_then(|result| result)
                    },
                    move |result| Message::PeriodicDone(generation, result),
                );
            }
            Message::PeriodicDone(generation, result) => {
                if generation != self.periodic_generation || self.periodic_aborter.take().is_none()
                {
                    return Task::none();
                }
                self.periodic_testing = false;
                if let Ok(delays) = result {
                    let unreachable =
                        !delays.is_empty() && delays.values().all(|delay| *delay == 0);
                    if !delays.is_empty()
                        && delays.values().all(|delay| *delay == 0)
                        && (self.node_delays.is_empty()
                            || self.node_delays.values().any(|delay| *delay > 0))
                    {
                        self.show_scheduled_unreachable_nodes(delays.len());
                    }
                    self.node_delays = delays;
                    self.proxy_order.get_mut().clear();
                    if unreachable
                        && self.settings.claude_protection.is_none()
                        && !self.settings.proxy_selection().is_off()
                    {
                        return self.recover_unreachable();
                    }
                }
                if matches!(self.page, Page::Proxies | Page::ApplicationProxy) {
                    return self.dispatch(Action::Refresh);
                }
            }

            Message::SiteAll => {
                if !self.can_check_sites() {
                    return Task::none();
                }
                self.site_results.clear();
                self.reset_site_filters();
                self.query.clear();
                self.site_show_results = false;
                self.site_has_run = true;
                self.list_offset = 0;
                self.site_generation = self.site_generation.wrapping_add(1);
                self.site_queue = ip_check::services()
                    .iter()
                    .map(|item| item.id.clone())
                    .collect();
                return self.start_site_queue();
            }
            Message::SiteRetest => {
                if !self.can_check_sites() {
                    return Task::none();
                }
                if self.site_category == CategoryFilter::All {
                    return self.update(Message::SiteAll);
                }
                let CategoryFilter::Group(group) = self.site_category else {
                    unreachable!();
                };
                self.reset_site_filters();
                self.site_category = CategoryFilter::Group(group);
                self.query.clear();
                self.site_results
                    .resize_with(ip_check::services().len(), || None);
                self.site_generation = self.site_generation.wrapping_add(1);
                self.site_has_run = true;
                self.site_detail = None;
                self.list_offset = 0;
                self.site_queue = ip_check::services()
                    .iter()
                    .enumerate()
                    .filter(|(_, service)| service.group == group)
                    .map(|(index, service)| {
                        self.site_results[index] = None;
                        service.id.clone()
                    })
                    .collect();
                return self.start_site_queue();
            }
            Message::SiteCancel => {
                self.cancel_site_checks();
            }
            Message::SiteProbe(url) => {
                if !self.snapshot.running
                    || self.working
                    || self.exiting
                    || self.site_busy.len() >= 3
                    || !self.site_busy.insert(url.clone())
                {
                    return Task::none();
                }
                if url != "exit-ip"
                    && let Some(index) = ip_check::services()
                        .iter()
                        .position(|service| service.id == url)
                    && let Some(result) = self.site_results.get_mut(index)
                {
                    *result = None;
                }
                let port = self.settings.mixed_port;
                let label = url.clone();
                let generation = self.site_generation;
                let (handle, registration) = AbortHandle::new_pair();
                self.site_aborters.insert(url.clone(), handle);
                return Task::perform(
                    async move {
                        Abortable::new(ip_check::check(&url, port), registration)
                            .await
                            .map_err(|_| "检测已取消".into())
                            .and_then(|result| result.map_err(|e| e.to_string()))
                    },
                    move |result| Message::SiteDone(generation, label.clone(), result),
                );
            }
            Message::SiteDone(generation, url, result) => {
                if generation != self.site_generation {
                    return Task::none();
                }
                self.site_busy.remove(&url);
                self.site_aborters.remove(&url);
                if let Some(index) = ip_check::services()
                    .iter()
                    .position(|service| service.id == url)
                {
                    self.site_results
                        .resize_with(ip_check::services().len(), || None);
                    self.site_results[index] = Some(result);
                }
                return self.start_site_queue();
            }
            #[cfg(target_os = "linux")]
            Message::StartupEnvironment(report) => {
                self.startup_trace.environment(report);
            }
            Message::Tray(command) => {
                // Native check items toggle on click; keep marks tied to confirmed core state.
                if let Some(tray) = &self.tray {
                    tray.refresh(&self.snapshot, self.presentation_language);
                }
                match command {
                    tray::Command::Show => {
                        self.startup_trace
                            .record("show_requested", serde_json::json!({"source":"tray_click"}));
                        return desktop_runtime::window::latest().map(Message::ShowWindow);
                    }
                    tray::Command::ToggleVpn => {
                        if self.snapshot.running
                            && (self.settings.claude_protection.is_some()
                                || self.claude.protection_pending.is_some())
                        {
                            return Task::none();
                        }
                        return self.dispatch(if self.snapshot.running {
                            Action::Stop
                        } else {
                            Action::Start
                        });
                    }
                    tray::Command::Exit => return self.request_exit(),
                    tray::Command::Rule => return self.dispatch(Action::Mode("rule".into())),
                    tray::Command::Global => return self.dispatch(Action::Mode("global".into())),
                    tray::Command::Direct => return self.dispatch(Action::Mode("direct".into())),
                    tray::Command::SystemProxy => {
                        return self.dispatch(Action::ToggleProxy(commands::ProxyMethod::System));
                    }
                    tray::Command::Tun => {
                        return self.dispatch(Action::ToggleProxy(commands::ProxyMethod::Tun));
                    }
                    tray::Command::ProxyOff => {
                        return self.dispatch(Action::ProxyMode(ProxyMode::Off));
                    }
                    tray::Command::Pac => {
                        return self.dispatch(Action::ToggleProxy(commands::ProxyMethod::Pac));
                    }
                    tray::Command::RefreshNodes => return self.dispatch(Action::RefreshTray),
                    tray::Command::ToggleTraySpeed => {
                        return self.dispatch(Action::TraySpeed(!self.settings.tray_speed));
                    }
                    #[cfg(target_os = "macos")]
                    tray::Command::ToggleTraySpeedHideIcon => {
                        return self.dispatch(Action::TraySpeedHideIcon(
                            !self.settings.tray_speed_hide_icon,
                        ));
                    }
                    tray::Command::Select(group, node) => {
                        return self.dispatch(Action::Select(group, node));
                    }
                    #[cfg(windows)]
                    tray::Command::OpenCmd => {
                        if let Err(error) = peko_client_runtime::platform::open_proxy_shell(
                            peko_client_runtime::platform::ProxyShell::Cmd,
                            self.settings.mixed_port,
                        ) {
                            self.show_notice(error.to_string(), true);
                        }
                        return Task::none();
                    }
                    #[cfg(windows)]
                    tray::Command::OpenPwsh => {
                        if let Err(error) = peko_client_runtime::platform::open_proxy_shell(
                            peko_client_runtime::platform::ProxyShell::PowerShell,
                            self.settings.mixed_port,
                        ) {
                            self.show_notice(error.to_string(), true);
                        }
                        return Task::none();
                    }
                }
            }
            Message::ShowWindow(Some(id)) => {
                self.tray_close_requested = None;
                self.visible = true;
                let mut tasks = vec![
                    desktop_runtime::window::show(id),
                    self.dispatch(Action::Refresh),
                ];
                if self.page == Page::ApplicationProxy && self.application_rules.editor.is_none() {
                    tasks.push(self.open_application_rules_page());
                }
                return Task::batch(tasks);
            }
            Message::ShowWindow(None) => {
                self.tray_close_requested = None;
                return self.open_window();
            }
            #[cfg(target_os = "linux")]
            Message::WindowCreated(_id) => {
                self.window_opening = false;
            }
            Message::HostRoutes(revision, routes) => {
                self.network_watch.finish(revision, routes);
            }
            Message::Tick => {
                self.offer_notification_settings();
                if let Some(startup) = &self.tray_startup
                    && let Some(result) = startup.poll()
                {
                    self.tray_startup_report = startup.diagnostics();
                    self.tray_startup = None;
                    match result {
                        Ok(tray) => {
                            self.tray_failure = None;
                            tray.update(&self.snapshot, self.presentation_language);
                            tray.speed(
                                &self.snapshot,
                                self.settings.tray_speed,
                                self.settings.tray_speed_hide_icon,
                            );
                            self.tray = Some(tray);
                            self.sync_tray_activity();
                            if let Some(id) = self.tray_close_requested.take() {
                                return self.update(Message::Window((
                                    id,
                                    desktop_runtime::window::Event::CloseRequested,
                                )));
                            }
                        }
                        Err(error) => {
                            self.tray_failure = Some(error.clone());
                            self.tray_close_requested = None;
                            self.show_notice(tray_unavailable(&error), true);
                            if !self.visible {
                                self.startup_trace.record(
                                    "show_requested",
                                    serde_json::json!({"source":"tray_failed"}),
                                );
                                return desktop_runtime::window::latest().map(Message::ShowWindow);
                            }
                        }
                    }
                }
                if self.updates.install_pending || self.updates.installing.is_some() {
                    self.updates.poll_install_stage();
                }
                if let Some(session) = self.updates.installing.clone()
                    && let Some((message, error)) = session.outcome()
                {
                    self.updates.installing = None;
                    self.updates.progress = None;
                    self.update_outcome(message, error);
                    if !error {
                        return self.exit();
                    }
                    self.read_installation_notice(Some(&session.directory));
                    update::cleanup(&session.directory);
                }
                if platform::exit_requested()
                    || peko::control::gui_exit_requested()
                    || self.engine.as_ref().is_some_and(|engine| {
                        engine
                            .try_lock()
                            .is_ok_and(|engine| engine.exit_requested())
                    })
                {
                    return self.exit();
                }
                if platform::show_requested() {
                    self.startup_trace.record(
                        "show_requested",
                        serde_json::json!({"source":"external_show_marker"}),
                    );
                    return desktop_runtime::window::latest().map(Message::ShowWindow);
                }
                if !self.visible && !self.settings.tray_speed {
                    self.hidden_ticks = (self.hidden_ticks + 1) % 5;
                    if self.hidden_ticks != 0 {
                        return Task::none();
                    }
                }
                if self
                    .refresh_failure
                    .as_ref()
                    .is_some_and(|failure| failure.waiting(std::time::Instant::now()))
                {
                    return Task::none();
                }
                // The console can start a stopped core or change preferences.
                // A stopped owner returns metadata without querying the core.
                let mut overview = self.overview_tick();
                if self.visible
                    && (self.page == Page::Settings
                        || (self.page == Page::Tests && self.pac_settings.open))
                    && !self.busy
                {
                    overview = Task::batch([overview, self.pac_poll()]);
                }
                if self.engine.is_some() && !self.busy {
                    let scope = if !self.visible {
                        Scope::Other
                    } else {
                        self.page.scope()
                    };
                    return Task::batch([overview, self.dispatch_scope(Action::Refresh, scope)]);
                }
                return overview;
            }
            Message::ResolveSubscriptionConflict(policy) => {
                if self.exiting
                    || self.subscription_busy
                    || self.settings.claude_protection.is_some()
                    || self.claude.protection_pending.is_some()
                {
                    return Task::none();
                }
                let Some(conflict) = self.subscription_conflict.take() else {
                    return Task::none();
                };
                let Some(engine) = self.engine.clone() else {
                    return Task::none();
                };
                let language = self.presentation_language;
                let updated_id = conflict.profile_id.clone();
                self.subscription_busy = true;
                self.subscription_reloads_core = self.snapshot.running
                    && self.settings.active_profile.as_deref() == Some(updated_id.as_str());
                return Task::perform(
                    async move {
                        let outcome =
                            Engine::resolve_subscription_conflict_shared(&engine, conflict, policy)
                                .await
                                .map(|()| messages::action_subscription_updated(language).into());
                        let notice = outcome.map_err(|e| format!("{e:#}"));
                        let engine = engine.lock().await;
                        if let Err(error) = &notice {
                            engine.record_failure(error);
                        }
                        let updated_active =
                            engine.settings.active_profile.as_deref() == Some(updated_id.as_str());
                        SubscriptionReply {
                            import: false,
                            edit_plugin: false,
                            updated: notice.is_ok(),
                            updated_active: updated_active && notice.is_ok(),
                            reauth_profile: None,
                            retry_activate: None,
                            view_revision: engine.view_revision(),
                            settings: engine.settings.clone(),
                            profiles: engine.profiles.clone(),
                            notice,
                            conflict: None,
                        }
                    },
                    |reply| Message::SubscriptionFinished(Box::new(reply)),
                );
            }
            Message::SubscriptionFinished(reply) => {
                let SubscriptionReply {
                    import,
                    edit_plugin,
                    updated,
                    updated_active,
                    reauth_profile,
                    retry_activate,
                    view_revision,
                    settings,
                    profiles,
                    notice,
                    conflict,
                } = *reply;
                self.subscription_busy = false;
                self.subscription_updating_id = None;
                self.subscription_reloads_core = false;
                if conflict.is_some() {
                    self.subscription_conflict = conflict;
                }
                let profiles_changed = profiles != self.profiles;
                if updated || profiles_changed {
                    self.reset_network_results();
                }
                if self.view_revision != view_revision {
                    self.node_delays.clear();
                    self.proxy_order.get_mut().clear();
                }
                self.view_revision = view_revision;
                self.settings = settings;
                for queued in &self.queued_actions {
                    queued.preview_appearance(&mut self.settings);
                }
                self.sync_appearance();
                self.profiles = profiles;

                let mut keep_modal_error = false;
                if import {
                    if notice.is_ok() {
                        self.import_open = false;
                        self.import_mode = import_plugins::ImportMode::Standard;
                        self.import_plugin_form.reset_for_close();
                        self.profile_name.clear();
                        self.profile_source.clear();
                        self.reset_import_age_key();
                    } else if let Err(error) = &notice
                        && self.import_open
                        && self.import_mode == import_plugins::ImportMode::Plugin
                    {
                        self.import_plugin_form.error = error.clone();
                        keep_modal_error = true;
                    }
                }
                if edit_plugin {
                    if notice.is_ok() {
                        self.reset_edit_age_key();
                        self.profile_editor = None;
                        self.notice_reauth_profile = None;
                    } else if let Err(error) = &notice {
                        let plugin_store = (!self.backend_remote)
                            .then(|| self.plugin_store().ok())
                            .flatten();
                        let language = self.presentation_language;
                        if let Some(editor) = &mut self.profile_editor {
                            editor.error = error.clone();
                            if let Some(form) = &mut editor.plugin_form {
                                if reauth_profile.is_some() {
                                    form.reauth_mode = true;
                                    form.reauth_message =
                                        peko_client_core::error_message::localize(error, language)
                                            .into_owned();
                                }
                                if let Some(store) = &plugin_store
                                    && let Ok(Some(binding)) =
                                        store.load_profile_plugin_binding(&editor.id)
                                {
                                    form.has_session = binding.session.is_some();
                                }
                            }
                            keep_modal_error = true;
                        }
                    }
                }

                if !keep_modal_error {
                    match notice {
                        Ok(message) if !message.is_empty() => self.show_notice(message, false),
                        Ok(_) => {}
                        Err(error) => {
                            self.show_notice(error, true);
                            if reauth_profile.is_some() {
                                self.notice_reauth_profile = reauth_profile;
                            }
                        }
                    }
                }
                if let Some(profile_id) = retry_activate {
                    if self.settings.active_profile.as_deref() == Some(profile_id.as_str()) {
                        if !self.snapshot.running {
                            return self.dispatch(Action::Start);
                        }
                        if updated_active {
                            return self.dispatch(Action::Refresh);
                        }
                    } else {
                        return self.dispatch(Action::Activate(profile_id));
                    }
                } else if updated_active {
                    return self.dispatch(Action::Refresh);
                }
            }
            Message::Finished(reply) => {
                let application_rules_context = self.application_rules_context();
                let application_capture_context = self.application_capture_context();
                self.claude.protection_pending = None;
                let reply = *reply;
                let library_critical = reply.rule_library.and_then(|library| {
                    let critical = library
                        .effect
                        .as_ref()
                        .filter(|_| library.critical)
                        .and_then(|effect| effect.as_ref().err())
                        .cloned();
                    self.rule_library.accept(library);
                    critical
                });
                // Only background refreshes are dispatched without marking the UI as working.
                let refresh = self.busy && !self.working;
                let poll_failed = reply.snapshot.is_none();
                let poll_unconfirmed = reply.running && poll_failed;
                if !poll_failed {
                    self.refresh_failure = None;
                }
                self.application_rules.poll_unconfirmed = poll_unconfirmed;
                self.application_capture
                    .sync_reply(reply.application_capture.clone(), poll_unconfirmed);
                if reply.protection_changed {
                    self.network_watch.invalidate();
                }
                self.network_watch.transition(false);
                self.network_watch.proxy(
                    reply
                        .snapshot
                        .as_ref()
                        .map(Snapshot::proxy_mode)
                        .or_else(|| {
                            (!reply.running && reply.notice.is_ok()).then_some(ProxyMode::Off)
                        }),
                );
                let subscription_failure = reply
                    .snapshot
                    .as_ref()
                    .and_then(|snapshot| snapshot.subscription_failure.as_ref())
                    .filter(|failure| self.snapshot.subscription_failure.as_ref() != Some(failure))
                    .cloned();
                if !self.geo_status.is_empty()
                    && !reply.geo_status.is_empty()
                    && self.geo_status != reply.geo_status
                {
                    self.reset_network_results();
                }
                if reply.profile_updated
                    || reply
                        .profiles
                        .as_ref()
                        .is_some_and(|profiles| profiles != &self.profiles)
                {
                    self.reset_network_results();
                }
                let protection_changed = reply.protection_changed;
                let external_change = self.view_revision != reply.view_revision;
                let diagnostics_available =
                    reply.running && reply.settings.claude_protection.is_none();
                let backend_changed = self.backend_remote != reply.remote;
                let recording = diagnostics_available && reply.request_diagnostics_enabled;
                let unconfirmed = diagnostics_available && reply.request_diagnostics_unconfirmed;
                if external_change || backend_changed || !diagnostics_available {
                    self.queued_actions
                        .retain(|action| !matches!(action, Action::RequestDiagnostics { .. }));
                }
                if external_change
                    || protection_changed
                    || reply.profile_updated
                    || self.settings.active_profile != reply.settings.active_profile
                    || self.snapshot.running != reply.running
                    || backend_changed
                    || self.connection_diagnostics.recording != recording
                    || self.connection_diagnostics.unconfirmed != unconfirmed
                {
                    self.update_connection_session(recording, unconfirmed, diagnostics_available);
                }
                self.view_revision = reply.view_revision;
                self.backend_remote = reply.remote;
                if external_change {
                    self.node_delays.clear();
                    self.proxy_order.get_mut().clear();
                }
                if protection_changed || external_change {
                    self.cancel_delay_checks();
                }
                if reply.profile_edit
                    && let Err(error) = &reply.notice
                    && let Some(editor) = &mut self.profile_editor
                {
                    editor.error = error.clone();
                }
                if reply.profile_import && reply.notice.is_ok() {
                    self.import_open = false;
                    self.profile_name.clear();
                    self.profile_source.clear();
                    self.reset_import_age_key();
                }
                self.busy = false;
                self.working = false;
                self.working_action.clear();
                self.core_activity = CoreActivity::Idle;
                self.autostart = reply.autostart;
                if let Some(doc) = reply.rule_document
                    && self.page == Page::Rules
                {
                    if self
                        .rule_state
                        .document
                        .as_ref()
                        .is_none_or(|old| old.profile_id != doc.profile_id)
                    {
                        self.rule_library.target.clear();
                    }
                    self.rule_state.set_geo_source(reply.settings.geo_source);
                    if reply.rules_applied
                        || (!self.rule_state.dirty() && !self.rule_state.has_editor())
                    {
                        let rules = ProfileRules::for_profile(
                            &reply.settings,
                            &doc.profile_id,
                            doc.builtin,
                        );
                        self.rule_state.load(doc, rules);
                    } else {
                        self.rule_state.refresh_document(doc);
                    }
                }
                // Refresh clean fields, retaining text the user is still editing.
                if self.mixed_port.trim().parse::<u16>() == Ok(self.settings.mixed_port) {
                    self.mixed_port = reply.settings.mixed_port.to_string();
                }
                if self.interval_input.trim().parse::<u32>()
                    == Ok(self.settings.delay_interval_minutes)
                {
                    self.interval_input = reply.settings.delay_interval_minutes.to_string();
                }
                if self.subscription_interval_input.trim().parse::<u32>()
                    == Ok(self.settings.subscription_update_interval_minutes)
                {
                    self.subscription_interval_input = reply
                        .settings
                        .subscription_update_interval_minutes
                        .to_string();
                }
                if self.update_interval_input.trim().parse::<u32>()
                    == Ok(self.settings.update_check_interval_minutes)
                {
                    self.update_interval_input =
                        reply.settings.update_check_interval_minutes.to_string();
                }
                if self.geo_interval_input.trim().parse::<u32>()
                    == Ok(self.settings.geo_update_interval_minutes)
                {
                    self.geo_interval_input =
                        reply.settings.geo_update_interval_minutes.to_string();
                }
                if self.pac_interval_input.trim().parse::<u32>()
                    == Ok(self.settings.pac_update_interval_minutes)
                {
                    self.pac_interval_input =
                        reply.settings.pac_update_interval_minutes.to_string();
                }
                if self.backup_webdav_url_input.trim() == self.settings.webdav_backup_url {
                    self.backup_webdav_url_input = reply.settings.webdav_backup_url.clone();
                }
                let update_channel_changed =
                    self.settings.update_prereleases != reply.settings.update_prereleases;
                let language_changed = self.settings.language != reply.settings.language;
                let traffic_settings_changed = self.settings.traffic_stats_enabled
                    != reply.settings.traffic_stats_enabled
                    || self.settings.traffic_stats_record_hosts
                        != reply.settings.traffic_stats_record_hosts
                    || self.settings.traffic_stats_record_apps
                        != reply.settings.traffic_stats_record_apps
                    || self.snapshot.running != reply.running;
                let override_context_changed = self.settings.global_override_enabled
                    != reply.settings.global_override_enabled
                    || self.settings.active_profile != reply.settings.active_profile;
                self.settings = reply.settings;
                if let Some(engine) = self.engine.as_ref().and_then(|e| e.try_lock().ok()) {
                    self.application_rules.loopback_ingress_supported =
                        engine.loopback_ingress_supported();
                    if !self.settings.global_override_enabled {
                        self.application_rules.override_prepend_rules_count = 0;
                    } else if override_context_changed {
                        self.application_rules.override_prepend_rules_count =
                            application_rules_view::active_override_prepend_count(&engine);
                    }
                } else if !self.settings.global_override_enabled {
                    self.application_rules.override_prepend_rules_count = 0;
                }
                if !self.settings.traffic_stats_enabled {
                    self.traffic.detail = None;
                }
                if self.settings.delay_interval_minutes == 0
                    || self.settings.claude_protection.is_some()
                {
                    self.cancel_periodic_delay();
                }
                self.rule_state.set_geo_source(self.settings.geo_source);
                if language_changed {
                    self.presentation_language = self.settings.language.resolve_desktop();
                    self.refresh_network_result();
                }
                if let Some(tray) = &self.tray {
                    tray.update(&self.snapshot, self.presentation_language);
                    tray.speed(
                        &self.snapshot,
                        self.settings.tray_speed,
                        self.settings.tray_speed_hide_icon,
                    );
                }
                if update_channel_changed {
                    self.updates.reset_channel();
                    if self.confirmation.as_ref().is_some_and(|confirmation| {
                        matches!(
                            confirmation.pending,
                            desktop_view::Pending::InstallUpdate(_)
                        )
                    }) {
                        self.confirmation = None;
                    }
                }
                // A completed Geo/network operation predates the queued appearance choices.
                for queued in &self.queued_actions {
                    queued.preview_appearance(&mut self.settings);
                }
                if !self
                    .queued_actions
                    .iter()
                    .any(|action| matches!(action, Action::NodeSort(_)))
                    && self.node_sort != self.settings.node_sort
                {
                    self.node_sort = self.settings.node_sort;
                    self.proxy_order.get_mut().clear();
                    self.group_offsets.clear();
                }
                self.sync_appearance();
                if let Some(nodes) = reply.tray_nodes
                    && let Some(tray) = &self.tray
                {
                    tray.nodes(nodes);
                }
                if let Some(profiles) = reply.profiles {
                    self.profiles = profiles;
                    if self
                        .rule_state
                        .document
                        .as_ref()
                        .is_some_and(|doc| !self.profiles.iter().any(|p| p.id == doc.profile_id))
                    {
                        if self.rule_state.dirty() || self.rule_state.has_editor() {
                            self.show_notice(
                                "该订阅已被另一客户端删除，未保存的规则草稿仍保留在当前页面。"
                                    .into(),
                                true,
                            );
                        } else {
                            self.rule_state = rules_view::State {
                                geo_source: self.settings.geo_source,
                                ..Default::default()
                            };
                        }
                    }
                }
                self.geo_status = reply.geo_status;
                if self.snapshot.running && !reply.running {
                    self.cancel_delay_checks();
                    self.node_delays.clear();
                    self.proxy_order.get_mut().clear();
                    self.group_expansion.clear();
                    self.group_offsets.clear();
                    self.cancel_site_checks();
                    self.claude.close();
                    self.claude.status = claude_view::Status::CoreStopped;
                }
                let recovery = reply
                    .snapshot
                    .as_ref()
                    .and_then(|snapshot| snapshot.core_recovery.as_ref());
                let core_failed = match recovery {
                    Some(CoreRecoveryStatus::Retrying) => false,
                    Some(CoreRecoveryStatus::Failed(error)) => {
                        self.core_failure.as_ref() != Some(error)
                    }
                    None => {
                        !reply.running
                            && (reply.start_requested
                                || (self.snapshot.running && reply.notice.is_err()))
                    }
                };
                if reply.running && recovery.is_none() {
                    self.core_stopped_by_user = false;
                    if self.core_failure.is_some() && self.notice_critical {
                        self.dismiss_notice();
                        self.restore_update_failure();
                    }
                    self.core_failure = None;
                } else if reply.running {
                    self.core_stopped_by_user = false;
                } else if reply.stop_requested && reply.notice.is_ok() {
                    self.core_stopped_by_user = true;
                    self.core_failure = None;
                } else if core_failed {
                    self.core_stopped_by_user = false;
                    self.core_failure = Some(match recovery {
                        Some(CoreRecoveryStatus::Failed(error)) => error.clone(),
                        _ => reply
                            .notice
                            .as_ref()
                            .err()
                            .cloned()
                            .unwrap_or_else(|| "内核已退出，请查看日志或重试启动。".into()),
                    });
                }
                self.snapshot.running = reply.running;
                if reply.snapshot.is_none() && self.settings.claude_protection.is_some() {
                    self.snapshot.protection_status =
                        peko_client_core::protection::status::Status {
                            state: peko_client_core::protection::status::State::Checking,
                            message: "暂时无法确认保护状态，正在等待重新验证".into(),
                        };
                }
                if let Some(mut snapshot) = reply.snapshot {
                    if let Some(protection) = &self.settings.claude_protection {
                        snapshot.proxies.proxies.remove(protection.route.as_str());
                        for proxy in snapshot.proxies.proxies.values_mut() {
                            proxy.all.retain(|name| name.as_str() != protection.route);
                        }
                    }
                    if let Some(guard) = &snapshot.claude_guard {
                        self.claude.guard_report(guard);
                    } else if reply.scope == Scope::Claude {
                        self.claude.clear_guard();
                    }
                    if let (Some(now), Some(previous)) = (
                        snapshot.connections_sampled_at,
                        self.snapshot.connections_sampled_at,
                    ) && let Some(elapsed) = now.checked_duration_since(previous)
                    {
                        connection::sample_rates(
                            &mut snapshot.connections.connections,
                            &self.snapshot.connections.connections,
                            elapsed,
                        );
                    }
                    if reply.scope == Scope::Proxies && snapshot.running {
                        if let Some(selected) = reply.selected_node.as_deref() {
                            for group in
                                peko_client_core::active_route::clear_collapsed_for_selected_group(
                                    &mut self.group_expansion,
                                    selected,
                                    &snapshot.proxies,
                                )
                            {
                                self.group_offsets.remove(group.as_str());
                            }
                        }
                        self.proxy_order.get_mut().clear();
                        let proxies = &snapshot.proxies.proxies;
                        self.group_expansion
                            .retain(|name, _| proxies.contains_key(name.as_str()));
                        self.group_offsets
                            .retain(|name, _| proxies.contains_key(name.as_str()));
                        let members = proxies
                            .values()
                            .flat_map(|p| p.all.iter().map(|n| n.as_str()))
                            .collect::<BTreeSet<_>>();
                        self.node_delays.retain(|name, _| {
                            proxies.contains_key(name.as_str()) || members.contains(name.as_str())
                        });
                    }
                    // Rules are static between explicit refreshes. Keep only the
                    // current page's data, including when an older poll finishes.
                    if snapshot.running
                        && self.visible
                        && matches!(self.page, Page::Proxies | Page::ApplicationProxy)
                        && reply.scope != Scope::Proxies
                    {
                        snapshot.proxies = std::mem::take(&mut self.snapshot.proxies);
                        snapshot.active_group = self.snapshot.active_group.clone();
                        snapshot.route_group = self.snapshot.route_group.clone();
                    }
                    if snapshot.running
                        && self.visible
                        && self.page == Page::Rules
                        && reply.scope != Scope::Rules
                    {
                        snapshot.rules = std::mem::take(&mut self.snapshot.rules);
                    }
                    if snapshot.running
                        && !matches!(
                            reply.scope,
                            Scope::Home | Scope::Connections | Scope::Traffic
                        )
                    {
                        snapshot.connections = std::mem::take(&mut self.snapshot.connections);
                        snapshot.connections_sampled_at =
                            self.snapshot.connections_sampled_at.take();
                        snapshot.connection_count = self.snapshot.connection_count;
                    }
                    self.snapshot = snapshot;
                    *self.connection_order.get_mut() = None;
                    self.snapshot.retain_scope(if self.visible {
                        self.page.scope()
                    } else {
                        Scope::Other
                    });
                }
                if let Some(tray) = &self.tray {
                    tray.update(&self.snapshot, self.presentation_language);
                    tray.speed(
                        &self.snapshot,
                        self.settings.tray_speed,
                        self.settings.tray_speed_hide_icon,
                    );
                }
                if let Some(error) = library_critical {
                    self.show_critical(error);
                } else if core_failed {
                    self.show_critical(self.core_failure.clone().unwrap_or_default());
                }
                match reply.notice {
                    Ok(notice) => {
                        if reply.profile_edit {
                            self.reset_edit_age_key();
                            self.profile_editor = None;
                        }
                        if let Some(error) = subscription_failure {
                            if error.critical {
                                self.show_critical(error.message);
                            } else {
                                self.show_notice(error.message, true);
                            }
                        } else if !notice.is_empty() {
                            if self.notice_network_recovery {
                                self.show_notice_followup(notice, false);
                            } else {
                                self.show_notice(notice, false);
                            }
                        }
                    }
                    Err(error) => {
                        if !core_failed {
                            if reply.recovery_failed {
                                self.show_critical(error);
                            } else if refresh && poll_failed {
                                self.show_refresh_failure(error);
                            } else {
                                self.show_notice(error, true);
                            }
                            if reply.reauth_profile.is_some() {
                                self.notice_reauth_profile = reply.reauth_profile;
                            }
                        }
                    }
                }
                // Start checking after core startup, so its mixed-port proxy is ready.
                let update_task = if !self.updates.started {
                    self.auto_check_update()
                } else {
                    Task::none()
                };
                let next_task = if let Some(action) = self.queued_actions.pop_front() {
                    self.dispatch(action)
                } else if self.pending_refresh {
                    self.pending_refresh = false;
                    self.dispatch(Action::Refresh)
                } else {
                    Task::none()
                };
                let protection_test = if protection_changed
                    && self.settings.claude_protection.is_some()
                    && self.page == Page::Claude
                    && !self.error
                {
                    self.claude_event(claude_view::Event::Start)
                } else {
                    Task::none()
                };
                let connection_records = if matches!(
                    self.connection_diagnostics.contents,
                    request_diagnostics::Contents::Idle
                ) {
                    self.refresh_connection_records()
                } else {
                    Task::none()
                };
                let application_rules = if !self.application_rules.poll_unconfirmed
                    && application_rules_context != self.application_rules_context()
                {
                    self.refresh_application_rules()
                } else {
                    Task::none()
                };
                let application_capture = if !self.application_capture.poll_unconfirmed
                    && application_capture_context != self.application_capture_context()
                {
                    self.refresh_application_capture()
                } else {
                    Task::none()
                };
                let doctor_refresh = if language_changed
                    && self.page == Page::Doctor
                    && self.doctor.report.is_some()
                    && !self.doctor.busy
                    && !self.doctor.fixing
                {
                    self.run_doctor()
                } else {
                    Task::none()
                };
                let traffic_refresh = if (traffic_settings_changed || reply.profile_updated)
                    && self.page == Page::Traffic
                    && self.engine.is_some()
                    && !self.traffic.busy
                {
                    self.refresh_traffic()
                } else {
                    Task::none()
                };
                return Task::batch([
                    update_task,
                    next_task,
                    protection_test,
                    connection_records,
                    application_rules,
                    application_capture,
                    doctor_refresh,
                    traffic_refresh,
                ]);
            }
            Message::NetworkTool(index) => {
                self.pac_settings.open = false;
                if network_tools::Tool::at(index).is_ok() {
                    self.clear_network_test();
                    self.network_tool = index;
                }
            }
            Message::ProbeCancel => {
                self.clear_network_test();
                self.set_network_result(NetworkResult::Cancelled);
            }
            Message::Probe(fields) => {
                if self.probing {
                    return Task::none();
                }
                if self.claude.protection_pending.is_some() {
                    self.set_network_result(NetworkResult::ProtectionPending);
                    return Task::none();
                }
                self.probing = true;
                self.test_results.clear();
                self.network_codes.clear();
                self.network_result = None;
                self.network_test_generation = self.network_test_generation.wrapping_add(1);
                let generation = self.network_test_generation;
                let url = self.test_url.clone();
                let port = self.snapshot.running.then_some(self.settings.mixed_port);
                let api = port.and_then(|_| peko::api::Api::new(&self.settings).ok());
                let protected = self.settings.claude_protection.is_some()
                    || self.claude.protection_pending.is_some();
                let tool = network_tools::Tool::at(self.network_tool)
                    .unwrap_or(network_tools::Tool::Website);
                let environment = network_tools::Environment {
                    port,
                    api,
                    protected,
                    udp_enabled: self.settings.udp,
                };
                let options = network_tools::Options::from_fields(&fields);
                let (task, handle) = Task::perform(
                    async move {
                        network_tools::run(tool, &url, environment, options)
                            .await
                            .map_err(|error| format!("{error:#}"))
                    },
                    move |result| Message::ProbeDone(generation, result),
                )
                .abortable();
                self.network_test_task = Some(handle);
                return task;
            }
            Message::PacSettingsDone(reply) => self.pac_settings.accept(*reply),
            Message::BrowserExtensionStatus => return self.refresh_browser_extension_status(),
            Message::BrowserExtensionInstall => return self.install_browser_extension(),
            Message::BrowserExtensionUninstall => return self.uninstall_browser_extension(),
            Message::BrowserExtensionOpenRepo => return self.open_browser_extension_repo(),
            Message::BrowserExtensionDone(reply) => {
                return self.finish_browser_extension(*reply);
            }
            Message::PluginsLoaded(result) => self.finish_plugins_loaded(result),
            Message::PluginInstalled(result) => return self.finish_plugin_installed(result),
            Message::PluginChecked(result) => return self.finish_plugin_checked(result),
            Message::PluginUpdated(result) => return self.finish_plugin_updated(result),
            Message::PluginSwitched(result) => return self.finish_plugin_switched(result),
            Message::PluginActionDone(mutated, result) => {
                return self.finish_plugin_action(mutated, result);
            }
            Message::PluginStoreRefreshed(result) => {
                return self.finish_plugin_store_refreshed(result);
            }
            Message::PluginStoreSourcesUpdated(result) => {
                return self.finish_plugin_store_sources_updated(result);
            }
            Message::BackupDone(reply) => self.finish_backup(reply),
            Message::ProbeDone(generation, result) => {
                if generation != self.network_test_generation || self.page != Page::Tests {
                    return Task::none();
                }
                self.probing = false;
                self.network_test_task = None;
                self.set_network_result(match result {
                    Ok(report) => NetworkResult::Report(report),
                    Err(error) => NetworkResult::Failed(error),
                });
            }
            Message::OverviewNetworkRefresh => return self.overview_network_refresh(),
            Message::OverviewServicesRefresh => return self.overview_services_refresh(),
            Message::OverviewPrivacy => self.privacy_hidden = !self.privacy_hidden,
            Message::OverviewHost(generation, result) => {
                self.overview_network_done(generation, |o| o.host = Some(result));
            }
            Message::OverviewDns(generation, result) => {
                self.overview_network_done(generation, |o| o.dns = Some(result));
            }
            Message::OverviewExit(generation, result) => {
                self.overview_network_done(generation, |o| o.exit = Some(result));
            }
            Message::OverviewService(generation, index, result) => {
                self.overview_service_done(generation, |o| {
                    if let Some(slot) = o.services.get_mut(index) {
                        *slot = Some(result);
                    }
                });
            }
            Message::Window((_, desktop_runtime::window::Event::Focused)) => {
                self.visible = true;
                let mut tasks = vec![self.dispatch(Action::Refresh)];
                if self.page == Page::ApplicationProxy && self.application_rules.editor.is_none() {
                    tasks.push(self.open_application_rules_page());
                }
                #[cfg(target_os = "macos")]
                tasks.push(self.prepare_notifications());
                return Task::batch(tasks);
            }
            Message::Window((id, desktop_runtime::window::Event::CloseRequested)) => {
                if self.application_capture.editor.is_some() {
                    return self
                        .leave_application_capture(application_capture_view::Leave::Window(id));
                }
                if self.application_rules.editor.is_some() {
                    return self.leave_application_rules(application_rules_view::Leave::Window(id));
                }
                let can_reopen = self.tray.is_some();
                #[cfg(target_os = "macos")]
                let can_reopen = can_reopen || self.mac_reopen_ready;
                if can_reopen {
                    self.visible = false;
                    self.invalidate_connection_view();
                    if self.overview.busy() {
                        self.overview.invalidate();
                    }
                    self.window_opening = false;
                    self.size_pending = false;
                    self.size_revision = self.size_revision.wrapping_add(1);
                    self.window_state_revision = self.window_state_revision.wrapping_add(1);
                    if let Some(handle) = self.window_state_debounce.take() {
                        handle.abort();
                    }
                    self.cancel_manual_delay_checks();
                    self.snapshot.retain_scope(Scope::Other);
                    if !self.rule_state.dirty() && !self.rule_state.has_editor() {
                        self.rule_state.release_document();
                    }
                    *self.connection_order.get_mut() = None;
                    self.proxy_order.get_mut().clear();
                    let stop_stream = self.dispatch_scope(Action::Refresh, Scope::Other);
                    return Task::batch([desktop_runtime::window::destroy(id), stop_stream]);
                }
                if self.tray_startup.is_some() && self.tray_close_requested.is_none() {
                    self.tray_close_requested = Some(id);
                    self.show_notice(
                        messages::tray_starting(self.presentation_language).into(),
                        false,
                    );
                    return Task::none();
                }
                self.tray_close_requested = None;
                return self.request_exit();
            }
            #[cfg(windows)]
            Message::SystemExit => {
                self.system_exit_requested = true;
                return self.exit();
            }
            Message::ExitWindowState(captured) => {
                if let Some((size, maximized, minimized)) = captured {
                    self.window_state.capture(size, maximized, minimized);
                }
                let state = self.window_state.clone();
                let engine = self.engine.clone();
                let language = self.presentation_language;
                return Task::perform(
                    async move {
                        if let Err(error) = state.save().await {
                            eprintln!(
                                "{}",
                                messages::window_state_save_failed(
                                    language,
                                    format_args!("{error:#}")
                                )
                            );
                        }
                        if let Some(engine) = engine {
                            engine
                                .lock()
                                .await
                                .shutdown_owner()
                                .await
                                .map_err(|e| e.to_string())
                        } else {
                            Ok(())
                        }
                    },
                    Message::ExitFinished,
                );
            }
            Message::ImportPluginInstalled(result) => {
                self.finish_import_plugin_install(result);
            }
            Message::ProfilePluginBindingLoaded(id, result) => {
                if let Some(editor) = &mut self.profile_editor
                    && editor.id == id
                    && let Some(form) = &mut editor.plugin_form
                {
                    match result {
                        Ok(Some(binding)) => form.apply_binding(&binding),
                        Ok(None) => {}
                        Err(error) => editor.error = error,
                    }
                }
            }
            Message::DoctorOpen => return self.open_doctor(),
            Message::DoctorRun => return self.run_doctor(),
            Message::DoctorOnline(online) => {
                if !self.doctor.busy && !self.doctor.fixing && self.doctor.online != online {
                    self.doctor.online = online;
                    if self.doctor.report.is_some() {
                        return self.run_doctor();
                    }
                }
            }
            Message::DoctorCategory(category) => {
                self.doctor.category = peko_client_core::doctor::Category::parse(&category);
            }
            Message::DoctorOnlyIssues(only_issues) => {
                self.doctor.only_issues = only_issues;
            }
            Message::DoctorToggleItem(id) => {
                if let Some(check) = self
                    .doctor
                    .report
                    .as_ref()
                    .and_then(|report| report.checks.iter().find(|item| item.id == id))
                {
                    let current = self
                        .doctor
                        .expanded_overrides
                        .get(&id)
                        .copied()
                        .unwrap_or_else(|| check.status.is_issue());
                    self.doctor.expanded_overrides.insert(id, !current);
                }
            }
            Message::DoctorFixAll => return self.request_doctor_fix_all_safe(),
            Message::DoctorFixPreview => {
                return self.request_doctor_fix(Vec::new(), true, false);
            }
            Message::DoctorFixOne(fix_id, privileged) => {
                return self.request_doctor_fix(vec![fix_id], false, privileged);
            }
            Message::DoctorJump(kind, target) => return self.doctor_jump(&kind, &target),
            Message::DoctorDismissFix => self.doctor.fix_report = None,
            Message::DoctorLoaded(generation, result) => {
                self.accept_doctor_report(generation, result);
            }
            Message::DoctorFixDone(generation, result) => {
                return self.accept_doctor_fix(generation, result);
            }
            Message::TrafficRefresh => return self.refresh_traffic(),
            Message::TrafficLoaded(generation, result) => {
                self.accept_traffic_reply(generation, result);
            }
            Message::TrafficToggleSettings => {
                self.traffic.settings_open = !self.traffic.settings_open;
            }
            Message::TrafficToggleDim(dim) => return self.toggle_traffic_dim(dim),
            Message::TrafficApplyPreset(preset) => return self.apply_traffic_preset(preset),
            Message::TrafficSetRange(index) => return self.set_traffic_range(index),
            Message::TrafficSetScope(index) => return self.set_traffic_scope(index),
            Message::TrafficSetSearch(value) => self.set_traffic_search(value),
            Message::TrafficSetSort(index) => self.set_traffic_sort(index),
            Message::TrafficSetPage(action) => self.set_traffic_page(&action),
            Message::TrafficAddFilter(dim, raw) => return self.add_traffic_filter(&dim, &raw),
            Message::TrafficRemoveFilter(dim) => return self.remove_traffic_filter(&dim),
            Message::TrafficClearFilters => return self.clear_traffic_filters(),
            Message::TrafficOpenDetail(row_id) => return self.open_traffic_detail(&row_id),
            Message::TrafficDetailLoaded(generation, result) => {
                self.accept_traffic_detail(generation, result);
            }
            Message::TrafficDetailRuleLoaded(generation, result) => {
                self.accept_traffic_detail_rule(generation, result);
            }
            Message::TrafficDetailRuleSelect { context, index } => {
                self.select_traffic_detail_rule_target(context, index);
            }
            Message::TrafficDetailRuleRouteMode(mode) => {
                self.select_traffic_detail_rule_route_mode(mode);
            }
            Message::TrafficDetailHostRule { host, action } => {
                return self.apply_traffic_detail_host_rule(host, &action);
            }
            Message::TrafficDetailRuleSave => return self.save_traffic_detail_rule(),
            Message::TrafficDetailRuleSaved(generation, result) => {
                return self.accept_traffic_detail_rule_saved(generation, result);
            }
            Message::TrafficDetailRouteApp => return self.route_traffic_detail_app(),
            Message::TrafficClearRequest => return self.request_clear_traffic(),
            Message::TrafficCleared(result) => return self.accept_traffic_cleared(result),
            Message::ExitFinished(result) => match result {
                Ok(()) => {
                    #[cfg(target_os = "macos")]
                    if let Some(session) = self.updates.installing.clone()
                        && let Err(error) = session.commit()
                    {
                        self.exiting = false;
                        self.show_critical(format!("更新交接失败：{error:#}"));
                        self.updates.progress = None;
                        self.updates.failure = Some(match session.cancel() {
                            Ok(()) => format!("更新失败：{error:#}"),
                            Err(cancel_error) => format!(
                                "更新失败：{error:#}；取消标记未送达安装助手（{cancel_error:#}）"
                            ),
                        });
                        return Task::none();
                    }
                    return desktop_runtime::exit();
                }
                Err(error) => {
                    if self.system_exit_requested {
                        return desktop_runtime::exit();
                    }
                    self.exiting = false;
                    self.show_critical(format!("退出失败：{error}"));
                    if self.updates.busy() {
                        let cancel_error = self
                            .updates
                            .installing
                            .as_ref()
                            .and_then(|session| session.cancel().err());
                        self.updates.progress = None;
                        self.updates.failure = Some(match cancel_error {
                            None => "更新失败：客户端无法正常退出，请检查代理恢复或内核状态".into(),
                            Some(cancel_error) => format!(
                                "更新失败：客户端无法正常退出；取消标记未送达安装助手（{cancel_error:#}），已阻止无确认替换，请等待助手超时后重试"
                            ),
                        });
                    }
                }
            },
        }
        Task::none()
    }

    fn install_download(&mut self, downloaded: Arc<update::Downloaded>) -> Task<Message> {
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            self.fail_update(peko_client_core::protection::READ_ONLY_NOTICE.into());
            return Task::none();
        }
        self.updates.prepare_install(downloaded.clone());
        let data_dir = startup_store().ok().map(|store| store.root);
        Task::perform(
            async move {
                match tokio::task::spawn_blocking(move || {
                    #[cfg(target_os = "macos")]
                    {
                        update::handoff_deferred_at(downloaded, data_dir)
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        update::handoff_at(downloaded, data_dir)
                    }
                })
                .await
                {
                    Ok(result) => result.map_err(|error| format!("{error:#}")),
                    Err(_) => Err("安装助手无法启动，请重试".into()),
                }
            },
            Message::UpdateHandoff,
        )
    }

    fn exit(&mut self) -> Task<Message> {
        if self.exiting {
            return Task::none();
        }
        self.cancel_delay_checks();
        self.cancel_site_checks();
        self.invalidate_connection_view();
        self.claude.shutdown();
        self.tray_startup = None;
        self.exiting = true;
        if let Some(handle) = self.window_state_debounce.take() {
            handle.abort();
        }
        desktop_runtime::window::latest().then(|id| match id {
            Some(id) => read_window_state(id).map(|state| Message::ExitWindowState(Some(state))),
            None => Task::done(Message::ExitWindowState(None)),
        })
    }

    fn start_site_queue(&mut self) -> Task<Message> {
        let mut tasks = Vec::new();
        while self.site_busy.len() < 3 {
            let Some(url) = self.site_queue.pop_front() else {
                break;
            };
            if !self.site_busy.contains(&url) {
                tasks.push(self.update(Message::SiteProbe(url)));
            }
        }
        Task::batch(tasks)
    }

    fn recover_unreachable(&mut self) -> Task<Message> {
        if self.recovery_aborter.is_some()
            || self.exiting
            || self.settings.claude_protection.is_some()
        {
            return Task::none();
        }
        let Some(engine) = self.engine.clone() else {
            return Task::none();
        };
        let generation = self.delay_generation;
        let (task, handle) = Task::perform(
            async move {
                Engine::recover_unreachable_shared(&engine)
                    .await
                    .map_err(|error| format!("{error:#}"))
            },
            move |result| Message::UnreachableRecovered(generation, result),
        )
        .abortable();
        self.recovery_aborter = Some(handle);
        task
    }

    /// Admits a manual check. Overlapping checks share the core's probe
    /// permits and de-duplicate identical probes, so these caps only bound
    /// queued work; a scheduled background run yields to the user's request.
    fn admit_manual_delay(&mut self, group: bool) -> bool {
        let full = if group {
            self.testing_groups.len() + self.testing_target_batches.len() >= MAX_GROUP_DELAYS
        } else {
            self.testing_nodes.len() >= MAX_NODE_DELAYS
        };
        if full {
            let message = match self.presentation_language {
                Language::SimplifiedChinese => "测速任务较多，请等待当前测速完成",
                _ => "Several speed tests are running; wait for them to finish",
            };
            self.show_notice(message.into(), false);
            return false;
        }
        self.cancel_periodic_delay();
        true
    }

    fn cancel_periodic_delay(&mut self) {
        self.periodic_generation = self.periodic_generation.wrapping_add(1);
        if let Some(handle) = self.periodic_aborter.take() {
            handle.abort();
        }
        self.periodic_testing = false;
    }

    pub(super) fn cancel_manual_delay_checks(&mut self) {
        self.delay_generation = self.delay_generation.wrapping_add(1);
        for (_, handle) in std::mem::take(&mut self.delay_aborters) {
            handle.abort();
        }
        for (_, handle) in std::mem::take(&mut self.target_batch_aborters) {
            handle.abort();
        }
        for (_, handle) in std::mem::take(&mut self.node_delay_aborters) {
            handle.abort();
        }
        self.testing_groups.clear();
        self.testing_target_batches.clear();
        self.testing_nodes.clear();
        self.node_delays.clear();
        self.proxy_order.get_mut().clear();
    }

    fn cancel_delay_checks(&mut self) {
        self.cancel_manual_delay_checks();
        self.cancel_periodic_delay();
        if let Some(handle) = self.recovery_aborter.take() {
            handle.abort();
        }
    }

    fn cancel_site_checks(&mut self) {
        self.site_generation = self.site_generation.wrapping_add(1);
        self.site_queue.clear();
        for (_, handle) in std::mem::take(&mut self.site_aborters) {
            handle.abort();
        }
        self.site_busy.clear();
    }

    fn set_window_size(&mut self, size: desktop_runtime::Size) {
        if !self.size_pending
            && size.width.is_finite()
            && size.height.is_finite()
            && size.width > 0.0
            && size.height > 0.0
        {
            self.window_width = format!("{:.0}", size.width);
            self.window_height = format!("{:.0}", size.height);
        }
    }

    fn open_window(&mut self) -> Task<Message> {
        if self.exiting || self.window_opening {
            return Task::none();
        }
        self.window_opening = true;
        self.visible = true;
        let (_, open) = desktop_runtime::window::open(desktop_runtime::window::Settings {
            size: self.window_state.size(),
            visible: true,
        });
        let mut tasks = vec![
            open.map(|id| {
                #[cfg(target_os = "linux")]
                {
                    Message::WindowCreated(id)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = id;
                    Message::Noop
                }
            }),
            self.dispatch(Action::Refresh),
        ];
        if self.page == Page::ApplicationProxy && self.application_rules.editor.is_none() {
            tasks.push(self.open_application_rules_page());
        }
        Task::batch(tasks)
    }

    fn schedule_window_state(&mut self, id: desktop_runtime::window::Id) -> Task<Message> {
        self.window_state_revision = self.window_state_revision.wrapping_add(1);
        if let Some(handle) = self.window_state_debounce.take() {
            handle.abort();
        }
        if self.exiting {
            return Task::none();
        }
        let revision = self.window_state_revision;
        let (task, handle) = Task::perform(
            async { tokio::time::sleep(Duration::from_millis(350)).await },
            move |_| Message::CaptureWindowState(revision, id),
        )
        .abortable();
        self.window_state_debounce = Some(handle);
        task
    }

    fn schedule_window_size(&mut self) -> Task<Message> {
        self.size_revision = self.size_revision.wrapping_add(1);
        self.size_pending = true;
        let (Ok(width), Ok(height)) = (
            self.window_width.parse::<u16>(),
            self.window_height.parse::<u16>(),
        ) else {
            self.size_pending = false;
            return Task::none();
        };
        if width == 0 || height == 0 || width > 16384 || height > 16384 {
            self.size_pending = false;
            return Task::none();
        }
        let revision = self.size_revision;
        let size = desktop_runtime::Size::new(
            f32::from(width).max(MIN_WINDOW_SIZE.width),
            f32::from(height).max(MIN_WINDOW_SIZE.height),
        );
        Task::perform(
            async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
            },
            move |_| Message::ApplyWindowSize(revision, size),
        )
    }

    fn is_node_testing_direct(&self, name: &str) -> bool {
        self.testing_nodes.contains(name)
            || self
                .testing_groups
                .values()
                .any(|nodes| nodes.contains(name))
            || self
                .testing_target_batches
                .values()
                .any(|nodes| nodes.contains(name))
    }

    fn own_node_delay(&self, name: &str) -> Option<u32> {
        if self.is_node_testing_direct(name) {
            return None;
        }
        self.node_delays.get(name).copied().or_else(|| {
            self.snapshot
                .proxies
                .proxies
                .get(name)
                .and_then(|proxy| proxy.delay)
        })
    }

    fn node_delay(&self, name: &str) -> Option<u32> {
        proxy_order::entry_delay(name, &self.snapshot.proxies, |name| {
            self.own_node_delay(name)
        })
    }

    fn node_testing(&self, name: &str) -> bool {
        proxy_order::entry_testing(
            name,
            &self.snapshot.proxies,
            |name| self.is_node_testing_direct(name),
            |name| self.own_node_delay(name).is_some(),
        )
    }

    fn reset_site_filters(&mut self) {
        self.site_category = CategoryFilter::All;
        self.site_status = StatusFilter::All;
        self.site_region = RegionFilter::All;
        self.site_detail = None;
    }

    fn site_result(&self, index: usize) -> Option<&Result<ip_check::CheckResult, String>> {
        self.site_results.get(index).and_then(Option::as_ref)
    }

    fn site_matches(&self, index: usize, query: &str) -> bool {
        let service = &ip_check::services()[index];
        let result = self.site_result(index);
        if let CategoryFilter::Group(group) = self.site_category
            && service.group != group
        {
            return false;
        }
        let status = Status::of(result);
        if let StatusFilter::Status(filter) = self.site_status
            && status != filter
        {
            return false;
        }
        match self.site_region {
            RegionFilter::All => {}
            RegionFilter::Unidentified if ip_report::region(result).is_some() => return false,
            RegionFilter::Country(code) if ip_report::region(result) != Some(code) => return false,
            _ => {}
        }
        let language = self.presentation_language;
        let country = result
            .and_then(|result| result.as_ref().ok())
            .map(|result| site_result_country(result, language))
            .filter(|country| !country.is_empty())
            .unwrap_or_else(|| messages::site_country_unknown(language));
        contains_query(&service.name, query)
            || contains_query(&service.group, query)
            || contains_query(status.label_in(language), query)
            || contains_query(&site_result_value(result, status, language), query)
            || contains_query(country, query)
            || match result {
                Some(Ok(result)) => {
                    contains_query(&result.summary, query) || contains_query(&result.country, query)
                }
                Some(Err(_)) => contains_query("超时或失败", query),
                None => contains_query("未检测 等待检测 检测中", query),
            }
    }

    fn sites_running(&self) -> bool {
        !self.site_busy.is_empty() || !self.site_queue.is_empty()
    }

    fn can_check_sites(&self) -> bool {
        self.snapshot.running && !self.working && !self.exiting && !self.sites_running()
    }

    fn ports_dirty(&self) -> bool {
        self.mixed_port.trim().parse::<u16>() != Ok(self.settings.mixed_port)
    }
}
fn site_result_value(
    result: Option<&Result<ip_check::CheckResult, String>>,
    status: Status,
    language: Language,
) -> Cow<'_, str> {
    let label = status.label_in(language);
    match result {
        Some(Ok(result))
            if result.authentication_check_skipped
                || status.summary_is_generic(&result.summary) =>
        {
            Cow::Borrowed(label)
        }
        Some(Ok(result)) => {
            let summary = status.summary_in(&result.summary, language);
            if summary == label {
                Cow::Borrowed(label)
            } else {
                Cow::Owned(format!("{label} · {summary}"))
            }
        }
        Some(Err(error)) => Cow::Borrowed(error),
        None => Cow::Borrowed(label),
    }
}

fn site_result_country(result: &ip_check::CheckResult, language: Language) -> &str {
    let country = peko::flags::country_text(ip_report::country_in(
        &result.country,
        result.authentication_check_skipped,
        language,
    ));
    match language {
        Language::SimplifiedChinese => country,
        _ => peko_client_core::countries::country_code(country)
            .and_then(peko_client_core::countries::english_name)
            .unwrap_or(country),
    }
}

fn bytes(value: u64) -> String {
    if value < 1024 {
        format!("{value} B")
    } else if value < 1024 * 1024 {
        format!("{:.1} KiB", value as f64 / 1024.0)
    } else if value < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", value as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GiB", value as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn read_window_state(
    id: desktop_runtime::window::Id,
) -> Task<(desktop_runtime::Size, bool, Option<bool>)> {
    desktop_runtime::window::is_maximized(id).then(move |maximized| {
        desktop_runtime::window::is_minimized(id).then(move |minimized| {
            desktop_runtime::window::size(id).map(move |size| (size, maximized, minimized))
        })
    })
}

fn verify_window_size(
    revision: u64,
    size: desktop_runtime::Size,
    id: desktop_runtime::window::Id,
    attempt: u8,
) -> Task<Message> {
    Task::perform(
        async { tokio::time::sleep(Duration::from_millis(100)).await },
        move |_| Message::VerifyWindowSize(revision, size, id, attempt),
    )
}

fn window_size_matches(desired: desktop_runtime::Size, actual: desktop_runtime::Size) -> bool {
    actual.width.is_finite()
        && actual.height.is_finite()
        && (desired.width - actual.width).abs() <= 1.0
        && (desired.height - actual.height).abs() <= 1.0
}

#[cfg(test)]
mod window_tests {
    use super::*;

    fn app() -> App {
        // Exercise real message handling without loading a store, starting the
        // core, or executing asynchronous update/network tasks.
        App::initial_state(Err(anyhow::anyhow!("geometry test")), None)
    }

    #[test]
    fn old_native_resize_does_not_cancel_restore_default() {
        let mut app = app();
        let id = desktop_runtime::window::Id::unique();
        let _ = app.update(Message::ResetWindowSize);
        let revision = app.size_revision;
        let _ = app.update(Message::Window((
            id,
            desktop_runtime::window::Event::Resized(desktop_runtime::Size::new(1200.0, 700.0)),
        )));
        assert_eq!(app.size_revision, revision);
        assert!(app.size_pending);
        assert_eq!(app.window_width, "950");
        let _ = app.update(Message::ResizeWindow(
            revision,
            DEFAULT_WINDOW_SIZE,
            Some(id),
        ));
        assert!(app.size_pending);
        let _ = app.update(Message::WindowSizeConfirmed(
            revision,
            DEFAULT_WINDOW_SIZE,
            id,
            0,
            DEFAULT_WINDOW_SIZE,
            false,
            Some(false),
        ));
        assert!(!app.size_pending);
        assert_eq!(
            (app.window_width.as_str(), app.window_height.as_str()),
            ("950", "700")
        );
    }

    #[test]
    fn obsolete_async_resize_cannot_overwrite_newer_input() {
        let mut app = app();
        let id = desktop_runtime::window::Id::unique();
        let _ = app.update(Message::WindowWidth("1400".into()));
        let obsolete = app.size_revision;
        let _ = app.update(Message::ResetWindowSize);
        for window in [None, Some(id)] {
            let _ = app.update(Message::ResizeWindow(
                obsolete,
                desktop_runtime::Size::new(1400.0, 700.0),
                window,
            ));
            assert!(app.size_pending);
            assert_eq!(app.window_width, "950");
        }
    }

    #[test]
    fn invalid_native_sizes_do_not_replace_window_inputs() {
        let mut app = app();
        for size in [
            desktop_runtime::Size::ZERO,
            desktop_runtime::Size::new(f32::NAN, 700.0),
            desktop_runtime::Size::new(950.0, f32::INFINITY),
        ] {
            let _ = app.update(Message::WindowSize(size));
            assert_eq!(
                (app.window_width.as_str(), app.window_height.as_str()),
                ("950", "700")
            );
        }
    }

    #[test]
    fn stale_or_maximized_geometry_cannot_replace_last_normal_dimensions() {
        let mut app = app();
        let normal = desktop_runtime::Size::new(900.0, 500.0);
        let _ = app.update(Message::WindowStateCaptured(0, normal, false, Some(false)));
        assert_eq!(app.window_state.size(), normal);
        let _ = app.schedule_window_state(desktop_runtime::window::Id::unique());
        let current = app.window_state_revision;
        let large = desktop_runtime::Size::new(1920.0, 1080.0);
        let _ = app.update(Message::WindowStateCaptured(0, large, false, Some(false)));
        let _ = app.update(Message::WindowStateCaptured(
            current,
            large,
            true,
            Some(false),
        ));
        let _ = app.update(Message::WindowStateCaptured(
            current,
            normal,
            false,
            Some(true),
        ));
        assert_eq!(app.window_state.size(), normal);
        assert_eq!(app.window_state_revision, current);
    }

    #[test]
    fn geometry_capture_during_pending_size_edit_keeps_last_normal_dimensions() {
        let mut app = app();
        let _ = app.update(Message::WindowWidth("1400".into()));
        let _ = app.update(Message::WindowStateCaptured(
            0,
            desktop_runtime::Size::new(1200.0, 700.0),
            false,
            Some(false),
        ));
        assert!(app.size_pending);
        assert_eq!(app.window_state.size(), DEFAULT_WINDOW_SIZE);
    }

    #[test]
    fn first_resize_with_provisional_dpi_is_retried_without_saving_it() {
        let mut app = app();
        let id = desktop_runtime::window::Id::unique();
        let _ = app.update(Message::ResetWindowSize);
        let revision = app.size_revision;
        let _ = app.update(Message::ResizeWindow(
            revision,
            DEFAULT_WINDOW_SIZE,
            Some(id),
        ));
        let inflated = desktop_runtime::Size::new(1900.0, 1400.0);
        let _ = app.update(Message::Window((
            id,
            desktop_runtime::window::Event::Resized(inflated),
        )));
        let _ = app.update(Message::WindowSizeConfirmed(
            revision,
            DEFAULT_WINDOW_SIZE,
            id,
            0,
            inflated,
            false,
            Some(false),
        ));
        assert!(app.size_pending);
        assert_eq!(app.window_state.size(), DEFAULT_WINDOW_SIZE);
        assert_eq!(
            (app.window_width.as_str(), app.window_height.as_str()),
            ("950", "700")
        );
        let _ = app.update(Message::WindowSizeConfirmed(
            revision,
            DEFAULT_WINDOW_SIZE,
            id,
            1,
            DEFAULT_WINDOW_SIZE,
            false,
            Some(false),
        ));
        assert!(!app.size_pending);
        assert_eq!(app.window_state.size(), DEFAULT_WINDOW_SIZE);
    }

    #[test]
    fn obsolete_resize_confirmation_cannot_finish_a_newer_edit() {
        let mut app = app();
        let id = desktop_runtime::window::Id::unique();
        let _ = app.update(Message::ResetWindowSize);
        let obsolete = app.size_revision;
        let _ = app.update(Message::WindowWidth("1200".into()));
        let _ = app.update(Message::WindowSizeConfirmed(
            obsolete,
            DEFAULT_WINDOW_SIZE,
            id,
            0,
            DEFAULT_WINDOW_SIZE,
            false,
            Some(false),
        ));
        assert!(app.size_pending);
        assert_eq!(app.window_width, "1200");
    }

    #[test]
    fn resize_confirmation_tolerates_fractional_dpi_rounding() {
        assert!(window_size_matches(
            DEFAULT_WINDOW_SIZE,
            desktop_runtime::Size::new(950.4, 699.6)
        ));
        assert!(!window_size_matches(
            DEFAULT_WINDOW_SIZE,
            desktop_runtime::Size::new(1425.0, 1050.0)
        ));
        assert!(!window_size_matches(
            DEFAULT_WINDOW_SIZE,
            desktop_runtime::Size::new(f32::NAN, 700.0)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn background_show_opens_only_one_window_with_saved_logical_geometry() {
        let mut app = app();
        let normal = desktop_runtime::Size::new(1100.0, 650.0);
        app.window_state.capture(normal, false, None);
        app.visible = false;
        let _ = app.update(Message::ShowWindow(None));
        assert!(app.visible);
        assert!(app.window_opening);
        let _ = app.update(Message::ShowWindow(None));
        assert!(app.window_opening);
        assert_eq!(app.window_state.size(), normal);
    }
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    #[test]
    fn connection_search_includes_sniffed_domain_and_matched_rule_payload() {
        let mut app = App::initial_state(Err(anyhow::anyhow!("view test")), None);
        app.snapshot.connections = serde_json::from_value(serde_json::json!({"connections":[
            {"id":"sniffed", "metadata":{"host":"", "sniffHost":"mail.google.com", "destinationIP":"192.0.2.1"}, "rule":"DomainSuffix", "rulePayload":"google.com", "chains":["DIRECT"]},
            {"id":"payload", "metadata":{"host":"192.0.2.2"}, "rule":"DomainSuffix", "rulePayload":"google.com", "chains":["Proxy"]},
            {"id":"unrelated", "metadata":{"host":"example.test"}, "rule":"Match", "chains":["Proxy"]}
        ]})).unwrap();
        for (query, expected) in [
            ("MAIL.GOOGLE.COM", vec![0]),
            ("google.com", vec![0, 1]),
            ("google.com direct", vec![0]),
            ("192.0.2.2", vec![1]),
        ] {
            let _ = app.update(Message::Query(query.into()));
            {
                let _view = app.connection_rows();
            }
            assert_eq!(app.connection_order.borrow().as_ref().unwrap(), &expected);
        }
    }

    #[test]
    fn connection_sort_applies_to_all_filtered_rows_before_pagination() {
        let mut app = App::initial_state(Err(anyhow::anyhow!("view test")), None);
        app.snapshot.connections = serde_json::from_value(serde_json::json!({"connections":
            (0..125).map(|index| serde_json::json!({"id": index.to_string(),
                "metadata": {"host": if index == 124 { "other.test" } else { "example.test" }, "process": "hidden-process"},
                "download": index, "rule":"MATCH"})).collect::<Vec<_>>()
        })).unwrap();
        let _ = app.update(Message::Query("example.test".into()));
        let _ = app.update(Message::ConnectionSort(ConnectionField::DownloadTotal));
        {
            let _view = app.connection_rows();
        }
        {
            let order = app.connection_order.borrow();
            let order = order.as_ref().unwrap();
            assert_eq!(order.len(), 124);
            assert_eq!(order[0], 123);
            assert_eq!(order[PAGE_SIZE], 63);
        }
        let _ = app.update(Message::ConnectionSort(ConnectionField::DownloadTotal));
        {
            let _view = app.connection_rows();
        }
        assert_eq!(app.connection_order.borrow().as_ref().unwrap()[0], 0);
        let _ = app.update(Message::Query("hidden-process".into()));
        {
            let _view = app.connection_rows();
        }
        assert_eq!(app.connection_order.borrow().as_ref().unwrap().len(), 125);
        let _ = app.update(Message::Query("nonexistent.test".into()));
        {
            let _view = app.connection_rows();
        }
        assert!(app.connection_order.borrow().as_ref().unwrap().is_empty());
    }

    #[test]
    fn proxy_search_lists_all_groups_without_materializing_all_matching_nodes() {
        fn nodes(groups: usize) -> usize {
            let mut app = App::initial_state(Err(anyhow::anyhow!("view test")), None);
            let mut proxies = serde_json::Map::new();
            let names: Vec<_> = (0..100).map(|i| format!("node-{i}")).collect();
            for name in &names {
                proxies.insert(name.clone(), serde_json::json!({"type":"HTTP"}));
            }
            for group in 0..groups {
                proxies.insert(
                    format!("group-{group}"),
                    serde_json::json!({"type":"Selector","now":"node-0","all":names}),
                );
            }
            app.snapshot.proxies =
                serde_json::from_value(serde_json::json!({"proxies":proxies})).unwrap();
            app.query = "node-".into();
            let (total, groups) = app.proxy_rows();
            assert_eq!(groups.len(), total);
            groups
                .iter()
                .map(|(_, pairs)| {
                    pairs
                        .iter()
                        .map(|pair| usize::from(pair.left.valid) + usize::from(pair.right.valid))
                        .sum::<usize>()
                })
                .sum::<usize>()
        }
        assert_eq!(nodes(5), nodes(500));
    }

    #[test]
    fn proxy_projection_shares_source_text_and_keeps_node_behavior() {
        let mut app = App::initial_state(Err(anyhow::anyhow!("view test")), None);
        let group_name = "代理 🌏";
        app.snapshot.proxies = serde_json::from_value(serde_json::json!({
            "proxies": {
                "代理 🌏": {
                    "type": "Selector",
                    "now": "🇯🇵 东京",
                    "all": ["🇯🇵 东京", "🇺🇸 美国"]
                },
                "🇯🇵 东京": {"type": "HTTP"},
                "🇺🇸 美国": {"type": "HTTP"}
            }
        }))
        .unwrap();
        app.group_expansion.insert(group_name.into(), true);

        let (total, groups) = app.proxy_rows();
        assert_eq!(total, 1);
        let (group, pairs) = &groups[0];
        let (source_group_name, source_group) = app
            .snapshot
            .proxies
            .proxies
            .get_key_value(group_name)
            .unwrap();
        assert_eq!(group.id.as_str(), group_name);
        assert_eq!(group.current.as_str(), "🇯🇵 东京");
        assert_eq!(
            group.id.as_str().as_ptr(),
            source_group_name.as_str().as_ptr()
        );
        assert_eq!(group.title.as_str().as_ptr(), group.id.as_str().as_ptr());
        assert_eq!(
            group.current.as_str().as_ptr(),
            source_group.now.as_str().as_ptr()
        );

        let nodes = [&pairs[0].left, &pairs[0].right];
        for node in &nodes {
            let source = source_group
                .all
                .iter()
                .find(|name| name.as_str() == node.name.as_str())
                .unwrap();
            let source_kind = &app.snapshot.proxies.proxies[node.name.as_str()].kind;
            assert_eq!(node.group.as_str().as_ptr(), group.id.as_str().as_ptr());
            assert_eq!(node.name.as_str().as_ptr(), source.as_str().as_ptr());
            assert_eq!(node.kind.as_str().as_ptr(), source_kind.as_str().as_ptr());
            assert_eq!(node.selected, node.name.as_str() == "🇯🇵 东京");
            assert_eq!(node.delay.as_str(), "未测速");
        }
        assert_eq!(
            nodes[0].delay.as_str().as_ptr(),
            nodes[1].delay.as_str().as_ptr()
        );
        let saved_name = nodes[0].name.clone();
        let saved_delay = nodes[0].delay.clone();
        let expected_name = saved_name.as_str().to_owned();
        drop(groups);
        app.node_delays.insert("🇯🇵 东京".into(), 0);
        app.node_delays.insert("🇺🇸 美国".into(), 320);
        let (_, updated) = app.proxy_rows();
        let updated_nodes = [&updated[0].1[0].left, &updated[0].1[0].right];
        let japan = updated_nodes
            .iter()
            .find(|node| node.name.as_str() == "🇯🇵 东京")
            .unwrap();
        let america = updated_nodes
            .iter()
            .find(|node| node.name.as_str() == "🇺🇸 美国")
            .unwrap();
        assert_eq!((japan.delay.as_str(), japan.tone), ("超时", 3));
        assert_eq!((america.delay.as_str(), america.tone), ("320 ms", 2));
        drop(updated);
        app.snapshot.proxies = Default::default();
        assert_eq!(saved_name.as_str(), expected_name);
        assert_eq!(saved_delay.as_str(), "未测速");
    }

    #[test]
    fn pagination_bounds_rows_without_losing_the_last_page() {
        for (total, expected) in [
            (0, 0),
            (1, 0),
            (60, 0),
            (61, 60),
            (120, 60),
            (100_000, 99_960),
        ] {
            let offset = last_page_offset(total);
            assert_eq!(offset, expected);
            assert!((0..total).skip(offset).take(PAGE_SIZE).count() <= PAGE_SIZE);
            if total > 0 {
                assert!(offset < total);
            }
        }
    }

    #[test]
    fn searching_supports_ascii_unicode_and_empty_queries() {
        assert!(contains_query("EXAMPLE.COM", "example"));
        assert!(contains_query("香港节点", "香港"));
        assert!(contains_query("École", "école"));
        assert!(contains_query("", ""));
        assert!(!contains_query("short", "much longer"));
    }
}

#[cfg(test)]
mod async_state_tests {
    use super::*;

    #[test]
    fn rapid_appearance_style_changes_keep_the_latest_choice_while_busy() {
        use peko_client_core::config::appearance::{Style, ThemeChoice};

        let mut app = App::initial_state(Err(anyhow::anyhow!("isolated test")), None);
        app.busy = true;
        for (choice, style) in [
            (ThemeChoice::Christmas, Style::Christmas),
            (ThemeChoice::Light, Style::Original),
            (ThemeChoice::Christmas, Style::Christmas),
        ] {
            let _ = app.dispatch(Action::ThemeChoice(choice));
            assert_eq!(app.settings.appearance_style, style);
        }
        assert_eq!(app.queued_actions.len(), 1);
        assert!(matches!(
            app.queued_actions.front(),
            Some(Action::ThemeChoice(ThemeChoice::Christmas))
        ));
    }
    fn app() -> App {
        App::initial_state(Err(anyhow::anyhow!("state test")), None)
    }

    #[test]
    fn desktop_test_notification_text_follows_the_selected_language() {
        assert_eq!(test_notification_text(Language::SimplifiedChinese), "喵!");
        assert_eq!(test_notification_text(Language::English), "Meow!");
    }

    #[test]
    fn menu_bar_failure_keeps_native_detail_when_language_changes() {
        let source =
            messages::startup_menu_bar_unavailable(Language::SimplifiedChinese, "native detail");
        assert_eq!(
            notice::localize_notice(&source, true, Language::English),
            "Menu bar icon unavailable: native detail"
        );
        assert_eq!(
            notice::localize_notice(&source, true, Language::SimplifiedChinese),
            "菜单栏图标不可用：native detail"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cached_dock_failure_can_be_projected_in_either_language() {
        let source =
            mac_desktop::DockFailure::QuitRegistrationFailed.message(Language::SimplifiedChinese);
        assert_eq!(
            notice::localize_notice(source, true, Language::English),
            "Could not register the macOS quit handler"
        );
        assert_eq!(
            notice::localize_notice(source, true, Language::SimplifiedChinese),
            source
        );
    }

    #[test]
    fn core_initialization_preserves_a_tray_failure_as_a_recoverable_warning() {
        let mut app = app();
        app.tray_failure = Some("当前桌面没有可用托盘宿主".into());
        app.prepare_initialization(None);
        assert!(app.core_failure.is_none());
        assert!(app.error && app.notice_visible);
        assert!(!app.notice_critical);
        let expected = if cfg!(target_os = "macos") {
            "菜单栏图标不可用：当前桌面没有可用托盘宿主"
        } else {
            "托盘不可用：当前桌面没有可用托盘宿主；关闭窗口将退出。"
        };
        assert_eq!(app.notice, expected);
        assert!(app.busy && app.working);
        app.show_notice("内核已启动".into(), false);
        assert!(app.error && app.notice_visible);
        assert_eq!(app.notice, expected);
    }

    #[test]
    fn initialization_presents_update_failure_after_clearing_the_placeholder_error() {
        let mut app = app();
        let failure = "更新失败：安装程序退出（代码 68）；请检查安装目录写入权限后重试";
        app.prepare_initialization(Some((failure.into(), true)));
        assert!(app.core_failure.is_none());
        assert!(app.busy && app.working);
        assert!(app.notice_visible && app.error && !app.notice_critical);
        assert_eq!(app.notice, failure);
        assert_eq!(app.updates.failure.as_deref(), Some(failure));
        assert_eq!(app.issue_events.back().unwrap()["error"], failure);
        let _ = app.update(Message::NoticeExpired(app.notice_revision));
        app.show_notice("内核已启动".into(), false);
        assert_eq!(app.notice, failure);
        assert!(app.notice_visible && app.error && !app.notice_critical);
    }

    #[test]
    fn successful_update_initialization_keeps_the_tray_warning_actionable() {
        let mut app = app();
        app.tray_failure = Some("当前桌面没有可用托盘宿主".into());
        app.prepare_initialization(Some(("已更新至测试版本".into(), false)));
        assert!(app.core_failure.is_none());
        assert!(app.notice_visible && app.error && !app.notice_critical);
        assert!(app.notice.contains("当前桌面没有可用托盘宿主"));
        assert_eq!(app.updates.outcome.as_deref(), Some("已更新至测试版本"));
    }

    #[test]
    fn retry_after_initialization_failure_is_available_and_not_queued_twice() {
        let mut app = app();
        assert!(app.ready_to_retry());
        assert!(app.core_failure.is_some());
        let _ = app.update(Message::RestartCore);
        assert!(app.busy && app.working);
        let _ = app.update(Message::RestartCore);
        assert!(app.queued_actions.is_empty());
        let _ = app.update(Message::CoreReady(Err("权限不足".into())));
        assert!(app.ready_to_retry());
        assert_eq!(app.core_failure.as_deref(), Some("权限不足"));
        let _ = app.update(Message::Navigate(Page::Settings));
        assert_eq!(app.core_failure.as_deref(), Some("权限不足"));
    }
    #[test]
    fn running_or_exiting_core_cannot_be_retried_and_success_clears_failure() {
        let mut app = app();
        app.exiting = true;
        let _ = app.update(Message::RestartCore);
        assert!(!app.busy);
        app.exiting = false;
        let _ = app.update(Message::Finished(Box::new(Reply {
            view_revision: 0,
            request_diagnostics_enabled: false,
            request_diagnostics_unconfirmed: false,
            remote: false,
            profile_edit: false,
            profile_import: false,
            profile_updated: false,
            selected_node: None,
            scope: Scope::Home,
            recovery_failed: false,
            start_requested: true,
            stop_requested: false,
            settings: app.settings.clone(),
            profiles: None,
            rule_document: None,
            rule_library: None,
            application_capture: None,
            rules_applied: false,
            snapshot: Some(Snapshot {
                running: true,
                ..Snapshot::default()
            }),
            notice: Ok("内核已启动".into()),
            running: true,
            geo_status: String::new(),
            autostart: false,
            protection_changed: false,
            tray_nodes: None,
            reauth_profile: None,
        })));
        assert!(app.core_failure.is_none());
        let _ = app.update(Message::RestartCore);
        assert!(!app.busy && app.queued_actions.is_empty());
    }
    #[test]
    fn settings_errors_preserve_the_original_core_failure() {
        let mut app = app();
        app.dismiss_notice();
        app.core_failure = Some("内核程序被系统阻止".into());
        let _ = app.update(Message::Finished(Box::new(Reply {
            view_revision: 0,
            request_diagnostics_enabled: false,
            request_diagnostics_unconfirmed: false,
            remote: false,
            profile_edit: false,
            profile_import: false,
            profile_updated: false,
            selected_node: None,
            scope: Scope::Other,
            recovery_failed: false,
            start_requested: false,
            stop_requested: false,
            settings: app.settings.clone(),
            profiles: None,
            rule_document: None,
            rule_library: None,
            application_capture: None,
            rules_applied: false,
            snapshot: None,
            notice: Err("无法修改开机启动登录任务：拒绝访问 (0x80070005)".into()),
            running: false,
            geo_status: String::new(),
            autostart: false,
            protection_changed: false,
            tray_nodes: None,
            reauth_profile: None,
        })));
        assert_eq!(app.core_failure.as_deref(), Some("内核程序被系统阻止"));
        assert!(app.notice.contains("开机启动"));
        assert!(app.error && app.notice_visible);
        assert!(!app.notice_critical);
        let _ = app.update(Message::Finished(Box::new(Reply {
            view_revision: 0,
            request_diagnostics_enabled: false,
            request_diagnostics_unconfirmed: false,
            remote: false,
            profile_edit: false,
            profile_import: false,
            profile_updated: false,
            selected_node: None,
            scope: Scope::Home,
            recovery_failed: false,
            start_requested: true,
            stop_requested: false,
            settings: app.settings.clone(),
            profiles: None,
            rule_document: None,
            rule_library: None,
            application_capture: None,
            rules_applied: false,
            snapshot: None,
            notice: Err("无法启动内核程序：拒绝访问".into()),
            running: false,
            geo_status: String::new(),
            autostart: false,
            protection_changed: false,
            tray_nodes: None,
            reauth_profile: None,
        })));
        assert_eq!(
            app.core_failure.as_deref(),
            Some("无法启动内核程序：拒绝访问")
        );
        assert!(app.notice_critical && app.notice_visible);
    }
    #[test]
    fn late_group_result_cannot_remove_new_work_or_restore_old_delays() {
        let mut app = app();
        let (old, _) = AbortHandle::new_pair();
        let old_watch = old.clone();
        app.delay_aborters.insert("group".into(), old);
        let obsolete = app.delay_generation;
        app.cancel_delay_checks();
        assert!(old_watch.is_aborted());
        let (new, _) = AbortHandle::new_pair();
        app.delay_aborters.insert("group".into(), new);
        app.testing_groups
            .insert("group".into(), BTreeSet::from(["node".into()]));
        let _ = app.update(Message::GroupDelayProgress(
            obsolete,
            "group".into(),
            "node".into(),
            999,
        ));
        assert!(app.node_testing("node"));
        assert!(app.node_delays.is_empty());
        let _ = app.update(Message::GroupDelayDone(
            obsolete,
            "group".into(),
            Ok(BTreeMap::from([("node".into(), 999)])),
        ));
        assert!(app.testing_groups.contains_key("group"));
        assert!(app.node_delays.is_empty());
        let _ = app.update(Message::GroupDelayProgress(
            app.delay_generation,
            "group".into(),
            "node".into(),
            42,
        ));
        assert!(!app.node_testing("node"));
        assert_eq!(app.node_delays["node"], 42);
        let _ = app.update(Message::GroupDelayDone(
            app.delay_generation,
            "group".into(),
            Ok(BTreeMap::from([("node".into(), 42)])),
        ));
        assert!(app.testing_groups.is_empty());
        assert_eq!(app.node_delays["node"], 42);
    }
    #[test]
    fn progressive_group_and_node_delay_updates_hide_stale_values_and_reveal_each_node() {
        let mut app = app();
        app.page = Page::Proxies;
        app.visible = true;
        app.snapshot.running = true;
        app.snapshot.active_group = Some("Proxy".into());
        app.snapshot.proxies = serde_json::from_str(
            r#"{"proxies":{"Proxy":{"type":"Selector","now":"Sub","all":["Sub","fast","slow"]},"Sub":{"type":"Selector","now":"fast","all":["fast"]},"fast":{"type":"Socks5","history":[{"delay":120}]},"slow":{"type":"Socks5","history":[{"delay":240}]}}}"#,
        )
        .unwrap();
        app.node_delays.insert("fast".into(), 120);
        app.node_delays.insert("slow".into(), 240);

        let generation = app.delay_generation;
        let (handle, _) = AbortHandle::new_pair();
        app.delay_aborters.insert("Proxy".into(), handle);
        app.testing_groups.insert(
            "Proxy".into(),
            BTreeSet::from(["fast".into(), "slow".into()]),
        );
        app.node_delays.remove("fast");
        app.node_delays.remove("slow");

        // While testing, stale history and cached delays stay hidden; Sub inherits fast's testing state.
        assert!(app.node_testing("fast"));
        assert!(app.node_testing("slow"));
        assert!(app.node_testing("Sub"));
        assert_eq!(app.node_delay("fast"), None);
        assert_eq!(app.node_delay("slow"), None);
        let (_, rows) = app.proxy_rows();
        let nodes = &rows[0].1;
        assert!(nodes[0].left.testing && nodes[0].left.delay.is_empty());
        assert!(nodes[0].right.testing && nodes[0].right.delay.is_empty());
        assert!(nodes[1].left.testing && nodes[1].left.delay.is_empty());

        // Fast finishes first and is displayed immediately while slow keeps spinning.
        let _ = app.update(Message::GroupDelayProgress(
            generation,
            "Proxy".into(),
            "fast".into(),
            18,
        ));
        assert!(!app.node_testing("fast"));
        assert!(!app.node_testing("Sub"));
        assert!(app.node_testing("slow"));
        assert_eq!(app.node_delay("fast"), Some(18));
        assert_eq!(app.node_delay("Sub"), Some(18));
        assert_eq!(app.node_delay("slow"), None);
        let (_, rows) = app.proxy_rows();
        let by_name = |name: &str| {
            rows[0]
                .1
                .iter()
                .flat_map(|pair| [&pair.left, &pair.right])
                .find(|item| item.valid && item.name.as_str() == name)
                .unwrap()
                .clone()
        };
        assert!(!by_name("fast").testing && by_name("fast").delay == "18 ms");
        assert!(!by_name("Sub").testing && by_name("Sub").delay == "18 ms");
        assert!(by_name("slow").testing && by_name("slow").delay.is_empty());

        // Failure cleans up any still-pending nodes without writing fake 0 timeouts.
        let _ = app.update(Message::GroupDelayDone(
            generation,
            "Proxy".into(),
            Err("controller error".into()),
        ));
        assert!(!app.node_testing("slow"));
        assert!(app.testing_groups.is_empty());
        assert_eq!(app.node_delays.get("slow"), None);
        assert_eq!(app.node_delays.get("fast"), Some(&18));

        // Single-node delay does not block working state and cancels cleanly.
        let (old, _) = AbortHandle::new_pair();
        let watched = old.clone();
        app.node_delay_aborters.insert("slow".into(), old);
        app.testing_nodes.insert("slow".into());
        assert!(app.node_testing("slow"));
        let obsolete = app.delay_generation;
        app.cancel_delay_checks();
        assert!(watched.is_aborted());
        assert!(!app.node_testing("slow"));
        let _ = app.update(Message::NodeDelayDone(obsolete, "slow".into(), Ok(33)));
        assert_eq!(app.node_delays.get("slow"), None);

        let (active, _) = AbortHandle::new_pair();
        app.node_delay_aborters.insert("slow".into(), active);
        app.testing_nodes.insert("slow".into());
        let _ = app.update(Message::NodeDelayDone(
            app.delay_generation,
            "slow".into(),
            Ok(55),
        ));
        assert!(!app.node_testing("slow"));
        assert_eq!(app.node_delays.get("slow"), Some(&55));
    }
    #[test]
    fn manual_delay_preempts_scheduled_run_and_reports_a_full_queue() {
        let mut app = app();
        let (periodic, _) = AbortHandle::new_pair();
        let watched = periodic.clone();
        app.periodic_aborter = Some(periodic);
        app.periodic_testing = true;
        let generation = app.periodic_generation;
        assert!(app.admit_manual_delay(true));
        assert!(watched.is_aborted());
        assert!(!app.periodic_testing);
        // Even if a fresh scheduled run starts right after preemption, the
        // aborted run's late result cannot clear or overwrite the new run.
        let (replacement, _) = AbortHandle::new_pair();
        app.periodic_aborter = Some(replacement);
        app.periodic_testing = true;
        let _ = app.update(Message::PeriodicDone(
            generation,
            Ok(BTreeMap::from([("node".into(), 999)])),
        ));
        assert!(app.periodic_testing);
        assert!(app.node_delays.is_empty());
        app.cancel_periodic_delay();

        for index in 0..MAX_GROUP_DELAYS {
            app.testing_groups
                .insert(format!("group-{index}"), BTreeSet::new());
        }
        app.notice.clear();
        app.notice_visible = false;
        let revision = app.notice_revision;
        assert!(!app.admit_manual_delay(true));
        // Non-error notices never open the desktop error banner in this fork.
        assert!(!app.notice_visible);
        assert_eq!(app.notice_revision, revision);
        assert!(app.admit_manual_delay(false));
        for index in 0..MAX_NODE_DELAYS {
            app.testing_nodes.insert(format!("node-{index}"));
        }
        assert!(!app.admit_manual_delay(false));
        assert!(!app.notice_visible);
    }
    #[test]
    fn late_periodic_result_cannot_replace_current_run() {
        let mut app = app();
        let obsolete = app.periodic_generation;
        app.cancel_delay_checks();
        let (handle, _) = AbortHandle::new_pair();
        app.periodic_aborter = Some(handle);
        app.periodic_testing = true;
        let _ = app.update(Message::PeriodicDone(
            obsolete,
            Ok(BTreeMap::from([("node".into(), 999)])),
        ));
        assert!(app.periodic_testing);
        assert!(app.node_delays.is_empty());
        let _ = app.update(Message::PeriodicDone(
            app.periodic_generation,
            Ok(BTreeMap::from([("node".into(), 42)])),
        ));
        assert!(!app.periodic_testing);
        assert_eq!(app.node_delays["node"], 42);
    }

    #[test]
    fn empty_group_delay_result_does_not_trigger_unreachable_recovery() {
        let mut app = app();
        app.settings.proxy_mode = ProxyMode::System;
        let (handle, _) = AbortHandle::new_pair();
        app.delay_aborters.insert("OnlyDirect".into(), handle);
        app.testing_groups
            .insert("OnlyDirect".into(), BTreeSet::new());
        let _ = app.update(Message::GroupDelayDone(
            app.delay_generation,
            "OnlyDirect".into(),
            Ok(BTreeMap::new()),
        ));
        assert!(app.recovery_aborter.is_none());
        assert!(!app.notice_network_recovery);
    }
    #[test]
    fn cancelled_recovery_cannot_clear_a_new_task_or_override_its_notice() {
        let mut app = app();
        let obsolete = app.delay_generation;
        let (old, _) = AbortHandle::new_pair();
        let watched = old.clone();
        app.recovery_aborter = Some(old);
        app.cancel_delay_checks();
        assert!(watched.is_aborted());
        let (current, _) = AbortHandle::new_pair();
        app.recovery_aborter = Some(current);
        app.dismiss_notice();
        app.show_notice("当前操作尚未结束".into(), true);
        let _ = app.update(Message::UnreachableRecovered(
            obsolete,
            Ok(Some("旧的恢复结果".into())),
        ));
        assert!(app.recovery_aborter.is_some());
        assert_eq!(app.notice, "当前操作尚未结束");
    }

    #[test]
    fn queued_port_save_contains_only_ports() {
        let mut app = app();
        app.busy = true;
        app.mixed_port = "8888".into();
        let _ = app.update(Message::SavePorts);
        app.settings.run_mode = "global".into();
        app.settings.delay_interval_minutes = 10;
        assert!(matches!(
            app.queued_actions.pop_front(),
            Some(Action::SavePorts(8888))
        ));
        assert_eq!(app.settings.run_mode, "global");
        assert_eq!(app.settings.delay_interval_minutes, 10);
    }
}

#[cfg(test)]
mod dev2_tests {
    use super::*;

    fn app() -> App {
        App::initial_state(Err(anyhow::anyhow!("isolated dev.2 test")), None)
    }

    fn result(state: ip_check::State, country: &str) -> Result<ip_check::CheckResult, String> {
        Ok(ip_check::CheckResult {
            state,
            summary: "可用".into(),
            country: country.into(),
            millis: Some(20),
            authentication_check_skipped: false,
            detail: "test evidence".into(),
            target_exit: None,
        })
    }

    #[test]
    fn retesting_a_target_exit_does_not_show_its_previous_measurement() {
        let mut app = app();
        app.snapshot.running = true;
        app.site_results
            .resize_with(ip_check::services().len(), || None);
        let target = ip_check::services()
            .iter()
            .position(|service| service.id == "AIUnlockTest_Claude")
            .unwrap();
        app.site_results[target] = Some(result(ip_check::State::Reachable, "香港"));
        app.site_results[0] = Some(result(ip_check::State::Identified, "美国"));
        let _ = app.update(Message::SiteProbe("AIUnlockTest_Claude".into()));
        assert!(app.site_results[target].is_none());
        assert!(app.site_results[0].is_some());
        assert!(app.site_busy.contains("AIUnlockTest_Claude"));
    }

    #[test]
    fn catalog_slots_replace_results_and_ignore_cancelled_generations() {
        let mut app = app();
        let id = ip_check::services()[1].id.clone();
        let old = app.site_generation;
        app.cancel_site_checks();
        let _ = app.update(Message::SiteDone(
            old,
            id.clone(),
            result(ip_check::State::Confirmed, "日本"),
        ));
        assert!(app.site_results.is_empty());
        let _ = app.update(Message::SiteDone(
            app.site_generation,
            id.clone(),
            result(ip_check::State::Confirmed, "日本"),
        ));
        let _ = app.update(Message::SiteDone(
            app.site_generation,
            id,
            result(ip_check::State::Partial, "日本"),
        ));
        let report = ip_report::Report::from_results(&app.site_results);
        assert_eq!(report.totals.completed(), 1);
        assert_eq!(report.totals.count(Status::Available), 0);
        assert_eq!(report.totals.count(Status::Partial), 1);
    }

    #[test]
    fn combined_filters_use_actual_region_and_summary_click_resets_other_filters() {
        let mut app = app();
        app.site_results
            .resize_with(ip_check::services().len(), || None);
        app.site_results[1] = Some(result(ip_check::State::Confirmed, "🇯🇵 日本"));
        app.site_results[2] = Some(result(ip_check::State::Restricted, "美国"));
        app.site_category = CategoryFilter::Group("AI");
        app.site_status = StatusFilter::Status(Status::Available);
        app.site_region = RegionFilter::Country("JP");
        assert!(app.site_matches(1, "chatgpt"));
        assert!(!app.site_matches(2, ""));
        assert!(!app.site_matches(1, "claude"));
        app.query = "old search".into();
        app.list_offset = 120;
        app.site_detail = Some(1);
        let _ = app.update(Message::SiteSummaryFilter(
            CategoryFilter::Group("AI"),
            StatusFilter::Status(Status::Restricted),
        ));
        assert!(app.query.is_empty());
        assert_eq!(app.site_region, RegionFilter::All);
        assert_eq!(app.list_offset, 0);
        assert_eq!(app.site_detail, None);
        assert!(app.site_show_results);
        assert!(app.site_matches(2, ""));
        assert_eq!(
            ip_report::Report::from_results(&app.site_results)
                .totals
                .completed(),
            2
        );
    }

    #[test]
    fn site_search_matches_the_displayed_result_and_region_in_both_languages() {
        let mut app = app();
        app.site_results
            .resize_with(ip_check::services().len(), || None);
        let index = ip_check::services()
            .iter()
            .position(|service| service.id == "MediaUnlockTest_DisneyPlus")
            .unwrap();
        let mut unconfirmed = result(ip_check::State::Unknown, "未提供").unwrap();
        unconfirmed.summary = "未确认可用性".into();
        for (language, region, skipped_region, missing_region, summary) in [
            (
                Language::SimplifiedChinese,
                "美国",
                "未提供",
                "未识别",
                "未确认可用性",
            ),
            (
                Language::English,
                "united states",
                "not provided",
                "unknown",
                "availability unconfirmed",
            ),
        ] {
            app.presentation_language = language;
            let status = Status::Unknown.label_in(language).to_lowercase();
            unconfirmed.authentication_check_skipped = true;
            unconfirmed.country = "未提供".into();
            app.site_results[index] = Some(Ok(unconfirmed.clone()));
            assert!(app.site_matches(index, &status), "{status}");
            assert!(app.site_matches(index, skipped_region), "{skipped_region}");
            unconfirmed.authentication_check_skipped = false;
            unconfirmed.country = "美国".into();
            app.site_results[index] = Some(Ok(unconfirmed.clone()));
            assert!(app.site_matches(index, &format!("{status} · {summary}")));
            assert!(app.site_matches(index, region), "{region}");
            assert!(app.site_matches(0, missing_region), "{missing_region}");
        }
        assert!(app.site_matches(index, "未确认可用性"));
        assert!(app.site_matches(0, "not checked"));
        assert!(!app.site_matches(index, "unrelated"));
    }

    #[test]
    fn report_navigation_and_filter_reset_keep_results_and_category_context() {
        let mut app = app();
        app.site_results
            .resize_with(ip_check::services().len(), || None);
        app.site_results[1] = Some(result(ip_check::State::Confirmed, "美国"));
        let _ = app.update(Message::SiteSummaryFilter(
            CategoryFilter::Group("AI"),
            StatusFilter::All,
        ));
        let _ = app.update(Message::Query("chatgpt".into()));
        let _ = app.update(Message::SiteStatus(StatusFilter::Status(Status::Available)));
        let _ = app.update(Message::SiteRegion(RegionFilter::Country("US")));
        let _ = app.update(Message::SiteResetFilters);
        assert_eq!(app.site_category, CategoryFilter::Group("AI"));
        assert!(app.site_show_results);
        assert!(app.query.is_empty());
        assert_eq!(app.site_status, StatusFilter::All);
        assert_eq!(app.site_region, RegionFilter::All);
        assert_eq!(
            ip_report::Report::from_results(&app.site_results)
                .totals
                .completed(),
            1
        );
        let _ = app.update(Message::SiteReport);
        assert!(!app.site_show_results);
        assert_eq!(app.site_category, CategoryFilter::All);
        assert_eq!(
            ip_report::Report::from_results(&app.site_results)
                .totals
                .completed(),
            1
        );
    }

    #[test]
    fn category_retest_preserves_other_results_and_return_does_not_cancel_running_checks() {
        let mut app = app();
        app.snapshot.running = true;
        app.site_results = ip_check::services()
            .iter()
            .map(|_| Some(result(ip_check::State::Confirmed, "美国")))
            .collect();
        let _ = app.update(Message::SiteSummaryFilter(
            CategoryFilter::Group("AI"),
            StatusFilter::All,
        ));
        let _ = app.update(Message::SiteRetest);
        assert!(app.site_show_results);
        assert!(app.site_has_run);
        assert_eq!(app.site_category, CategoryFilter::Group("AI"));
        for (index, service) in ip_check::services().iter().enumerate() {
            assert_eq!(app.site_result(index).is_none(), service.group == "AI");
        }
        let checking: BTreeSet<_> = app
            .site_busy
            .iter()
            .chain(app.site_queue.iter())
            .cloned()
            .collect();
        let expected: BTreeSet<_> = ip_check::services()
            .iter()
            .filter(|service| service.group == "AI")
            .map(|service| service.id.clone())
            .collect();
        assert!(!expected.is_empty());
        assert_eq!(checking, expected);
        let generation = app.site_generation;
        let _ = app.update(Message::SiteReport);
        assert!(!app.site_show_results);
        assert!(app.sites_running());
        assert_eq!(generation, app.site_generation);
        let _ = app.update(Message::SiteCancel);
        assert!(!app.sites_running());
        let _ = app.update(Message::SiteDone(
            generation,
            ip_check::services()[1].id.clone(),
            result(ip_check::State::Confirmed, "美国"),
        ));
        assert!(app.site_result(1).is_none());
    }

    #[test]
    fn one_key_check_opens_live_report_and_disabled_core_keeps_existing_results() {
        let mut app = app();
        app.site_results
            .push(Some(result(ip_check::State::Identified, "美国")));
        app.site_show_results = true;
        let _ = app.update(Message::SiteAll);
        assert!(app.site_show_results);
        assert_eq!(app.site_results.len(), 1);
        app.snapshot.running = true;
        let _ = app.update(Message::SiteAll);
        assert!(!app.site_show_results);
        assert!(app.site_has_run);
        assert!(app.sites_running());
        assert!(app.site_results.is_empty());
        assert_eq!(app.site_category, CategoryFilter::All);
        assert_eq!(
            app.site_busy.len() + app.site_queue.len(),
            ip_check::services().len()
        );
        let generation = app.site_generation;
        let _ = app.update(Message::SiteAll);
        assert_eq!(generation, app.site_generation);
        app.cancel_site_checks();
    }

    #[test]
    fn ordering_cache_is_bounded_reused_and_released_when_leaving_proxy_page() {
        let mut app = app();
        let names: Vec<_> = (0..125).rev().map(|i| format!("node{i}")).collect();
        let mut proxies = serde_json::Map::new();
        for group in 0..12 {
            proxies.insert(
                format!("group-{group}"),
                serde_json::json!({"type":"Selector", "all":names}),
            );
        }
        app.snapshot.proxies =
            serde_json::from_value(serde_json::json!({"proxies":proxies})).unwrap();
        app.query = "node".into();
        drop(app.proxy_rows());
        assert_eq!(app.proxy_order.borrow().len(), GROUP_SEARCH_EXPANSION_LIMIT);
        let old_pointer = app.proxy_order.borrow().values().next().unwrap().as_ptr();
        drop(app.proxy_rows());
        assert_eq!(
            app.proxy_order.borrow().values().next().unwrap().as_ptr(),
            old_pointer
        );
        app.group_offsets.insert("group-0".into(), 60);
        let _ = app.update(Message::NodeSort(NodeSort::Name));
        assert!(app.group_offsets.is_empty());
        assert!(app.proxy_order.borrow().is_empty());
        drop(app.proxy_rows());
        assert_eq!(app.proxy_order.borrow().len(), GROUP_SEARCH_EXPANSION_LIMIT);
        let _ = app.update(Message::Navigate(Page::Home));
        assert!(app.proxy_order.borrow().is_empty());
    }

    #[test]
    fn old_settings_receive_default_sort_and_new_preferences_round_trip() {
        let mut json = serde_json::to_value(Settings::default()).unwrap();
        json.as_object_mut().unwrap().remove("node_sort");
        json.as_object_mut()
            .unwrap()
            .remove("proxy_groups_paginated");
        json.as_object_mut().unwrap().remove("profiles_paginated");
        let settings: Settings = serde_json::from_value(json).unwrap();
        assert_eq!(settings.node_sort, NodeSort::Name);
        assert!(!settings.proxy_groups_paginated);
        assert!(!settings.profiles_paginated);
        let paginated = Settings {
            proxy_groups_paginated: true,
            profiles_paginated: true,
            ..Settings::default()
        };
        let decoded: Settings =
            serde_json::from_slice(&serde_json::to_vec(&paginated).unwrap()).unwrap();
        assert!(decoded.proxy_groups_paginated);
        assert!(decoded.profiles_paginated);
        for mode in NodeSort::ALL {
            let settings = Settings {
                node_sort: mode,
                ..Settings::default()
            };
            let decoded: Settings =
                serde_json::from_slice(&serde_json::to_vec(&settings).unwrap()).unwrap();
            assert_eq!(decoded.node_sort, mode);
        }
    }

    #[test]
    fn subscription_import_does_not_block_global_ui_busy_state() {
        let root = tempfile::tempdir().unwrap();
        let resources = root.path().join("resources");
        std::fs::create_dir(&resources).unwrap();
        std::fs::write(
            resources.join(if cfg!(windows) { "meow.exe" } else { "meow" }),
            b"fixture",
        )
        .unwrap();
        std::fs::write(
            resources.join("default.yaml"),
            b"proxies: []\nrules: [MATCH,DIRECT]\n",
        )
        .unwrap();
        let files = peko::assets::GEO_FILES
            .iter()
            .map(|name| {
                let path = resources.join(name);
                std::fs::write(&path, b"fixture").unwrap();
                let (sha256, size) = peko::assets::hash_file(&path).unwrap();
                peko::assets::GeoFile {
                    name: (*name).into(),
                    source: String::new(),
                    sha256,
                    size,
                }
            })
            .collect();
        let manifest = peko::assets::GeoManifest {
            version: "fixture".into(),
            updated: 0,
            installed_at: None,
            source: Default::default(),
            files,
        };
        std::fs::write(
            resources.join(peko::assets::MANIFEST),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let store = peko::config::Store::at(root.path().join("data")).unwrap();
        let engine = Engine::with_resources(store, resources).unwrap();
        let mut app = App::initial_state(Ok(engine), None);
        app.import_open = true;
        app.profile_name = "Test".into();
        app.profile_source = "https://example.test/sub".into();

        let _ = app.update(Message::ImportProfile);
        assert!(app.subscription_busy);
        assert!(app.subscription_updating_id.is_none());
        assert!(!app.busy, "subscription import must not set global busy");
        assert!(
            !app.working,
            "subscription import must not set global working"
        );
        let data = peko_desktop_protocol::UiData::default();
        let mut models = peko_desktop_protocol::models::ViewModels::default();
        models.attach(&data);
        app.present(&data, &mut models);
        assert!(data.get_subscription_busy());
        assert_eq!(data.get_subscription_updating_id(), "");
        assert!(!data.get_modal_can_accept());

        let profile = Profile {
            age_secret_key: None,
            builtin: false,
            id: "sub-1".into(),
            name: "Test".into(),
            source: "https://example.test/sub".into(),
            usage: None,
            updated: 1,
        };
        let _ = app.update(Message::SubscriptionFinished(Box::new(SubscriptionReply {
            import: true,
            edit_plugin: false,
            updated: false,
            updated_active: false,
            reauth_profile: None,
            retry_activate: None,
            view_revision: 1,
            settings: app.settings.clone(),
            profiles: vec![profile.clone()],
            notice: Ok("配置已导入".into()),
            conflict: None,
        })));
        assert!(!app.subscription_busy);
        assert!(app.subscription_updating_id.is_none());
        assert!(!app.import_open);
        assert_eq!(app.profiles.len(), 1);
        assert_eq!(app.profiles[0].id, profile.id);
        app.present(&data, &mut models);
        assert!(!data.get_subscription_busy());
        assert_eq!(data.get_subscription_updating_id(), "");
    }

    #[test]
    fn tray_status_ignores_transient_notice_errors_and_reflects_real_failures() {
        use peko::icons::{Status, TrayVisual, status_from_state, tray_visual_from_state};

        let mut app = app();
        app.core_failure = None;
        app.snapshot.running = true;
        app.snapshot.system_proxy = true;

        let visual = |app: &App| {
            let (starting, reloading, protected, error) = app.tray_activity();
            tray_visual_from_state(
                app.snapshot.running,
                starting,
                reloading,
                app.snapshot.system_proxy,
                app.snapshot.tun,
                app.snapshot.pac,
                protected,
                error,
            )
        };
        let status = |app: &App| {
            let (starting, reloading, protected, error) = app.tray_activity();
            status_from_state(
                app.snapshot.running,
                starting,
                reloading,
                app.snapshot.tun,
                protected,
                error,
            )
        };

        assert_eq!(visual(&app), TrayVisual::SystemProxy);
        assert_eq!(status(&app), Status::Proxy);

        app.show_update_check_failure("连接超时".into());
        assert!(app.error && app.notice_visible);
        assert_eq!(visual(&app), TrayVisual::SystemProxy);
        assert_eq!(status(&app), Status::Proxy);

        app.dismiss_notice();
        assert!(app.error && !app.notice_visible);
        assert_eq!(visual(&app), TrayVisual::SystemProxy);
        assert_eq!(status(&app), Status::Proxy);

        app.snapshot.running = false;
        app.core_stopped_by_user = true;
        assert_eq!(visual(&app), TrayVisual::Idle);
        assert_eq!(status(&app), Status::Idle);

        app.core_stopped_by_user = false;
        assert_eq!(visual(&app), TrayVisual::Error);
        assert_eq!(status(&app), Status::Error);

        app.snapshot.running = true;
        app.settings.claude_protection =
            Some(Arc::new(peko_client_core::protection::Protection::new(
                "fixture".into(),
                "node".into(),
                peko_client_core::protection::Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: vec![],
                },
            )));
        app.snapshot.protection_status = peko_client_core::protection::status::Status::observe(
            true,
            false,
            true,
            true,
            Some((false, "保护连接断开")),
        );
        assert_eq!(visual(&app), TrayVisual::Error);
        assert_eq!(status(&app), Status::Error);

        app.snapshot.protection_status = peko_client_core::protection::status::Status::observe(
            true,
            false,
            true,
            true,
            Some((true, "")),
        );
        assert_eq!(visual(&app), TrayVisual::Guard);
        assert_eq!(status(&app), Status::Guard);
    }
}
