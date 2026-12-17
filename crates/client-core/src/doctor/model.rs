use crate::{config::Language, messages};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Install,
    Storage,
    Runtime,
    Network,
    Privilege,
    Online,
}

impl Category {
    pub const ALL: [Self; 6] = [
        Self::Install,
        Self::Storage,
        Self::Runtime,
        Self::Network,
        Self::Privilege,
        Self::Online,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Storage => "storage",
            Self::Runtime => "runtime",
            Self::Network => "network",
            Self::Privilege => "privilege",
            Self::Online => "online",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "install" => Some(Self::Install),
            "storage" => Some(Self::Storage),
            "runtime" => Some(Self::Runtime),
            "network" => Some(Self::Network),
            "privilege" => Some(Self::Privilege),
            "online" => Some(Self::Online),
            _ => None,
        }
    }

    pub fn title(self, language: Language) -> &'static str {
        match self {
            Self::Install => messages::doctor_category_install(language),
            Self::Storage => messages::doctor_category_storage(language),
            Self::Runtime => messages::doctor_category_runtime(language),
            Self::Network => messages::doctor_category_network(language),
            Self::Privilege => messages::doctor_category_privilege(language),
            Self::Online => messages::doctor_category_online(language),
        }
    }

    fn order(self) -> usize {
        match self {
            Self::Install => 0,
            Self::Storage => 1,
            Self::Runtime => 2,
            Self::Network => 3,
            Self::Privilege => 4,
            Self::Online => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Warn,
    Fail,
    Unknown,
    Skipped,
}

impl Status {
    pub fn is_issue(self) -> bool {
        matches!(self, Self::Warn | Self::Fail | Self::Unknown)
    }

    pub fn label(self, language: Language) -> &'static str {
        match self {
            Self::Pass => messages::doctor_status_pass(language),
            Self::Warn => messages::doctor_status_warn(language),
            Self::Fail => messages::doctor_status_fail(language),
            Self::Unknown => messages::doctor_status_unknown(language),
            Self::Skipped => messages::doctor_status_skipped(language),
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::Pass => "OK",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
            Self::Unknown => "?",
            Self::Skipped => "SKIP",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixTier {
    Manual,
    SafeAuto,
    PrivilegedGuided,
    DestructiveManual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    None,
    Fix,
    PrivilegedFix,
    OpenGlobalOverride,
    OpenSubscriptions,
    OpenRules,
    OpenSettingsNetwork,
    OpenSettingsUpdates,
    OpenSettingsGeneral,
    OpenNetworkTool,
    OpenProtection,
    CopyCommand,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceEntry {
    pub label: String,
    pub value: String,
}

impl EvidenceEntry {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remediation {
    pub tier: FixTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_id: Option<String>,
    pub action: ActionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_target: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub category: Category,
    pub title: String,
    pub status: Status,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

impl CheckResult {
    pub fn pass(
        id: impl Into<String>,
        category: Category,
        title: impl Into<String>,
        summary: impl Into<String>,
        elapsed_ms: u64,
    ) -> Self {
        Self {
            id: id.into(),
            category,
            title: title.into(),
            status: Status::Pass,
            summary: summary.into(),
            code: None,
            elapsed_ms,
            evidence: Vec::new(),
            remediation: None,
        }
    }

    pub fn skipped(
        id: impl Into<String>,
        category: Category,
        title: impl Into<String>,
        summary: impl Into<String>,
        code: Option<&str>,
        elapsed_ms: u64,
    ) -> Self {
        Self {
            id: id.into(),
            category,
            title: title.into(),
            status: Status::Skipped,
            summary: summary.into(),
            code: code.map(str::to_owned),
            elapsed_ms,
            evidence: Vec::new(),
            remediation: None,
        }
    }

    pub fn issue(
        id: impl Into<String>,
        category: Category,
        title: impl Into<String>,
        status: Status,
        summary: impl Into<String>,
        code: impl Into<String>,
        elapsed_ms: u64,
    ) -> Self {
        Self {
            id: id.into(),
            category,
            title: title.into(),
            status,
            summary: summary.into(),
            code: Some(code.into()),
            elapsed_ms,
            evidence: Vec::new(),
            remediation: None,
        }
    }

    pub fn with_evidence(mut self, evidence: Vec<EvidenceEntry>) -> Self {
        self.evidence = evidence;
        self
    }

    pub fn with_remediation(mut self, remediation: Remediation) -> Self {
        self.remediation = Some(remediation);
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportCounts {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub unknown: usize,
    pub skipped: usize,
}

impl ReportCounts {
    pub fn add(&mut self, status: Status) {
        match status {
            Status::Pass => self.pass += 1,
            Status::Warn => self.warn += 1,
            Status::Fail => self.fail += 1,
            Status::Unknown => self.unknown += 1,
            Status::Skipped => self.skipped += 1,
        }
    }

    pub fn overall(&self) -> Status {
        if self.fail > 0 {
            Status::Fail
        } else if self.warn > 0 {
            Status::Warn
        } else if self.unknown > 0 {
            Status::Unknown
        } else {
            Status::Pass
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategorySummary {
    pub category: Category,
    pub title: String,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub unknown: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema: u32,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub captured_at: String,
    pub online: bool,
    pub elapsed_ms: u64,
    pub overall: Status,
    pub counts: ReportCounts,
    pub categories: Vec<CategorySummary>,
    pub checks: Vec<CheckResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnoseIssue {
    pub id: String,
    pub category: Category,
    pub status: Status,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnoseSummary {
    pub schema: u32,
    pub overall: Status,
    pub counts: ReportCounts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<DiagnoseIssue>,
}

mod language_serde {
    use crate::config::Language;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(language: &Language, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(language.tag())
    }

    pub fn default_value() -> Language {
        Language::SimplifiedChinese
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Language, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        Ok(raw
            .as_deref()
            .and_then(Language::from_tag)
            .unwrap_or(Language::SimplifiedChinese))
    }
}

pub const KNOWN_FIX_IDS: &[&str] = &[
    "runtime.clean_stale_endpoint",
    "network.switch_mixed_port",
    "network.repair_system_proxy",
    "install.refresh_geo",
    "runtime.restart_core",
    "integration.resolve_autostart",
    "integration.sync_service",
    "privilege.tun_env",
];

pub fn is_known_fix_id(id: &str) -> bool {
    KNOWN_FIX_IDS.contains(&id)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixRequest {
    #[serde(default)]
    pub fix_ids: Vec<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub allow_privileged: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FixItemStatus {
    Planned,
    Applied,
    Skipped,
    Blocked,
    Failed,
}

impl FixItemStatus {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Planned => "PLAN",
            Self::Applied => "FIXED",
            Self::Skipped => "SKIP",
            Self::Blocked => "BLOCKED",
            Self::Failed => "FAIL",
        }
    }

    pub fn label(self, language: Language) -> &'static str {
        match self {
            Self::Planned => messages::doctor_fix_status_planned(language),
            Self::Applied => messages::doctor_fix_status_applied(language),
            Self::Skipped => messages::doctor_fix_status_skipped(language),
            Self::Blocked => messages::doctor_fix_status_blocked(language),
            Self::Failed => messages::doctor_fix_status_failed(language),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixItemResult {
    pub check_id: String,
    pub fix_id: String,
    pub tier: FixTier,
    pub status: FixItemStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixCounts {
    pub planned: usize,
    pub applied: usize,
    pub skipped: usize,
    pub blocked: usize,
    pub failed: usize,
}

impl FixCounts {
    pub fn add(&mut self, status: FixItemStatus) {
        match status {
            FixItemStatus::Planned => self.planned += 1,
            FixItemStatus::Applied => self.applied += 1,
            FixItemStatus::Skipped => self.skipped += 1,
            FixItemStatus::Blocked => self.blocked += 1,
            FixItemStatus::Failed => self.failed += 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixReport {
    pub schema: u32,
    pub dry_run: bool,
    pub allow_privileged: bool,
    pub elapsed_ms: u64,
    pub counts: FixCounts,
    pub items: Vec<FixItemResult>,
    pub report: DoctorReport,
}

impl FixReport {
    pub fn new(
        dry_run: bool,
        allow_privileged: bool,
        elapsed_ms: u64,
        items: Vec<FixItemResult>,
        report: DoctorReport,
    ) -> Self {
        let mut counts = FixCounts::default();
        for item in &items {
            counts.add(item.status);
        }
        Self {
            schema: SCHEMA,
            dry_run,
            allow_privileged,
            elapsed_ms,
            counts,
            items,
            report,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFix {
    pub check_id: String,
    pub check_code: Option<String>,
    pub fix_id: String,
    pub tier: FixTier,
    pub action_target: Option<String>,
    pub summary: String,
    pub command: Option<String>,
    pub pre_status: FixItemStatus,
    pub detail: Option<String>,
}

pub fn plan_fixes(
    report: &DoctorReport,
    request: &FixRequest,
    language: Language,
) -> Vec<PlannedFix> {
    let mut seen = BTreeSet::new();
    let mut planned = Vec::new();
    for check in &report.checks {
        if !check.status.is_issue() {
            continue;
        }
        let Some(remediation) = &check.remediation else {
            continue;
        };
        let Some(fix_id) = remediation.fix_id.as_deref() else {
            continue;
        };
        if !request.fix_ids.is_empty() && !request.fix_ids.iter().any(|id| id == fix_id) {
            continue;
        }
        if !seen.insert(fix_id.to_owned()) {
            continue;
        }
        let (pre_status, detail) = if let Some(reason) = &remediation.blocked_reason {
            (FixItemStatus::Blocked, Some(reason.clone()))
        } else if matches!(
            remediation.tier,
            FixTier::Manual | FixTier::DestructiveManual
        ) {
            (
                FixItemStatus::Blocked,
                Some(
                    language
                        .text(
                            "仅支持人工排查或破坏性操作，自动修复不会执行。",
                            "Manual or destructive remediation is never executed automatically.",
                        )
                        .to_owned(),
                ),
            )
        } else if remediation.tier == FixTier::PrivilegedGuided && !request.allow_privileged {
            (
                FixItemStatus::Blocked,
                Some(
                    language
                        .text(
                            "该修复项需要管理员权限；传入 --allow-privileged 并确认后方可执行。",
                            "This fix requires administrator privileges; pass --allow-privileged and confirm to run.",
                        )
                        .to_owned(),
                ),
            )
        } else {
            (FixItemStatus::Planned, None)
        };
        planned.push(PlannedFix {
            check_id: check.id.clone(),
            check_code: check.code.clone(),
            fix_id: fix_id.to_owned(),
            tier: remediation.tier,
            action_target: remediation.action_target.clone(),
            summary: remediation.summary.clone(),
            command: remediation.command.clone(),
            pre_status,
            detail,
        });
    }
    for requested in &request.fix_ids {
        if !seen.insert(requested.clone()) {
            continue;
        }
        planned.push(PlannedFix {
            check_id: String::new(),
            check_code: None,
            fix_id: requested.clone(),
            tier: if requested == "privilege.tun_env" {
                FixTier::PrivilegedGuided
            } else {
                FixTier::SafeAuto
            },
            action_target: None,
            summary: language
                .text(
                    "当前检测未发现对应问题，无需修复。",
                    "No matching issue detected; fix skipped.",
                )
                .to_owned(),
            command: None,
            pre_status: FixItemStatus::Skipped,
            detail: None,
        });
    }
    planned
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorOptions {
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub categories: Option<Vec<Category>>,
    #[serde(default = "language_serde::default_value", with = "language_serde")]
    pub language: Language,
    #[serde(default)]
    pub all_users: bool,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            online: false,
            categories: None,
            language: Language::SimplifiedChinese,
            all_users: false,
        }
    }
}

impl DoctorOptions {
    pub fn includes(&self, category: Category) -> bool {
        match &self.categories {
            None => true,
            Some(selected) => selected.contains(&category),
        }
    }

    pub fn runs_online(&self) -> bool {
        self.online
            || self
                .categories
                .as_ref()
                .is_some_and(|selected| selected.contains(&Category::Online))
    }
}

pub trait HostCheckProvider {
    fn id(&self) -> &'static str;
    fn category(&self) -> Category;
    fn run(&self, options: &DoctorOptions) -> Vec<CheckResult>;
}

const CANONICAL_CHECK_ORDER: &[&str] = &[
    "install.resources",
    "install.core_binary",
    "install.geodata",
    "install.update_failure",
    "storage.data_dir",
    "storage.core_files",
    "storage.effective_config",
    "storage.config_performance",
    "storage.profile_state",
    "runtime.backend",
    "runtime.service",
    "runtime.core",
    "runtime.startup_failure",
    "runtime.startup_performance",
    "runtime.protection",
    "network.mixed_port",
    "network.proxy_drift",
    "network.env_conflict",
    "network.tun_routes",
    "network.dns_coexistence",
    "privilege.tun_env",
    "integration.autostart",
    "integration.desktop_tray",
    "online.proxy_loopback",
    "online.dns_compare",
    "online.dns_upstream_latency",
    "online.measurements",
];

fn canonical_rank(id: &str) -> (usize, &str) {
    let index = CANONICAL_CHECK_ORDER
        .iter()
        .position(|candidate| *candidate == id)
        .unwrap_or(CANONICAL_CHECK_ORDER.len());
    (index, id)
}

impl DoctorReport {
    pub fn from_checks(
        mut checks: Vec<CheckResult>,
        online: bool,
        elapsed_ms: u64,
        language: Language,
    ) -> Self {
        checks.sort_by(|left, right| {
            left.category
                .order()
                .cmp(&right.category.order())
                .then_with(|| canonical_rank(&left.id).cmp(&canonical_rank(&right.id)))
        });

        let mut counts = ReportCounts::default();
        let mut by_category: BTreeMap<Category, ReportCounts> = BTreeMap::new();
        for check in &checks {
            counts.add(check.status);
            by_category
                .entry(check.category)
                .or_default()
                .add(check.status);
        }
        let categories = Category::ALL
            .into_iter()
            .filter_map(|category| {
                let category_counts = by_category.get(&category)?;
                Some(CategorySummary {
                    category,
                    title: category.title(language).to_owned(),
                    pass: category_counts.pass,
                    warn: category_counts.warn,
                    fail: category_counts.fail,
                    unknown: category_counts.unknown,
                    skipped: category_counts.skipped,
                })
            })
            .collect();

        Self {
            schema: SCHEMA,
            version: crate::VERSION.to_owned(),
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            captured_at: crate::support::timestamp(),
            online,
            elapsed_ms,
            overall: counts.overall(),
            counts,
            categories,
            checks,
        }
    }

    pub fn diagnose_summary(&self) -> DiagnoseSummary {
        let issues = self
            .checks
            .iter()
            .filter(|check| check.status.is_issue())
            .map(|check| DiagnoseIssue {
                id: check.id.clone(),
                category: check.category,
                status: check.status,
                code: check.code.clone(),
            })
            .collect();
        DiagnoseSummary {
            schema: SCHEMA,
            overall: self.overall,
            counts: self.counts.clone(),
            issues,
        }
    }
}
