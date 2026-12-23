use super::*;
use crate::control::{
    DesktopApplicationRulesChange, DesktopApplicationRulesDocument, DesktopApplicationRulesReceipt,
    DesktopApplicationRulesStatus as Status,
};
use peko_client_core::api::{Connection, Connections, Metadata, Text, VersionCapabilities};
use peko_client_core::config::multi_subscription::SecondaryProfile;
use peko_client_core::desktop_application_rules::{self as rules, DefaultOutbound, Rule};
use peko_client_core::rule_manager::{self, BrowserSiteRule, RoutingPipelineOrder, SiteRuleScope};
use peko_client_core::site_routing::rule_matches_connection_host;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub(super) const CAPABILITY_LOCAL_APP_LOOPBACK_INGRESS: &str = "local-app-loopback-ingress";

#[derive(Clone, PartialEq, Eq)]
pub(super) struct AppliedRules {
    profile: String,
    source_digest: String,
    rules_revision: String,
    capture_generation: Option<uuid::Uuid>,
    loopback_ingress: bool,
}

#[derive(Clone)]
pub(super) struct RuntimeReceipt {
    digest: String,
    rules: Option<AppliedRules>,
}

#[derive(Default)]
pub(crate) struct RuntimeReceiptState {
    receipt: Option<RuntimeReceipt>,
    loopback_ingress_supported: bool,
    probed_binary: Option<(PathBuf, u64, u64, u32, bool)>,
}

impl RuntimeReceipt {
    pub(super) fn new(yaml: &str, rules: Option<AppliedRules>) -> Self {
        Self {
            digest: digest(yaml),
            rules,
        }
    }

    pub(super) fn matches(&self, yaml: &str) -> bool {
        self.digest == digest(yaml)
    }

    pub(super) fn rules(&self) -> Option<AppliedRules> {
        self.rules.clone()
    }
}

#[derive(Clone)]
pub(crate) struct ProfilePayload {
    pub(crate) ordinary: String,
    pub(super) rule_tun: Option<String>,
    receipt: Option<AppliedRules>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RuleIngress {
    Unavailable,
    Tun,
    TunAndLoopback,
    Capture(uuid::Uuid),
}

pub(super) fn has_enabled_app_scoped_site_rules(settings: &Settings) -> bool {
    settings.browser_site_rules.iter().any(|rule| {
        rule.enabled && matches!(&rule.scope, SiteRuleScope::App { app } if !app.trim().is_empty())
    })
}

pub(super) fn site_rule_scope_counts(rules: &[BrowserSiteRule]) -> (usize, usize, usize) {
    let mut pinned = 0usize;
    let mut global = 0usize;
    let mut app = 0usize;
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        match &rule.scope {
            SiteRuleScope::Pinned => pinned += 1,
            SiteRuleScope::Global => global += 1,
            SiteRuleScope::App { .. } => app += 1,
        }
    }
    (pinned, global, app)
}

impl ProfilePayload {
    pub(super) fn plain(ordinary: String) -> Self {
        Self {
            ordinary,
            rule_tun: None,
            receipt: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn compile_with_segments(
        store: &Store,
        profiles: Option<&[Profile]>,
        raw: &str,
        ordinary: String,
        pinned_len: usize,
        global_site_len: usize,
        settings: &Settings,
        id: &str,
        ingress: RuleIngress,
    ) -> Result<Self> {
        let (app_rules, default_outbound) =
            if settings.desktop_application_proxy_mode == rules::ApplicationProxyMode::Off {
                (Vec::new(), None)
            } else {
                rules::effective_rules_and_default(settings, id)
            };
        let active = ingress != RuleIngress::Unavailable
            && settings.claude_protection.is_none()
            && (rules::is_active_for_settings(settings, id)
                || has_enabled_app_scoped_site_rules(settings));
        let (rule_tun, receipt) = if active {
            // Keep the ordinary configuration intact, including its groups. A live
            // profile commit chooses the variant after reading the controller state.
            let mut eligible = settings.clone();
            eligible.run_mode = "rule".into();
            let (core_ingress, capture_generation, loopback_ingress) = match ingress {
                RuleIngress::Unavailable => unreachable!("binding requires a trusted ingress"),
                RuleIngress::Tun => (rules::Ingress::Tun, None, false),
                RuleIngress::TunAndLoopback => (rules::Ingress::TunAndLoopback, None, true),
                RuleIngress::Capture(generation) => {
                    (rules::Ingress::ManagedApplication, Some(generation), false)
                }
            };
            let mut referenced = rules::referenced_secondary_profiles_for_settings(settings, id);
            referenced.extend(rule_manager::referenced_browser_site_profiles(
                &settings.browser_site_rules,
                Some(id),
            ));
            let loaded_secondary = load_secondary_profiles(store, profiles, id, Some(&referenced));
            let secondary_views: Vec<SecondaryProfile<'_>> = loaded_secondary
                .iter()
                .map(|(sec_id, sec_name, sec_raw)| SecondaryProfile {
                    id: sec_id.as_str(),
                    name: sec_name.as_str(),
                    raw: sec_raw.as_str(),
                })
                .collect();
            let pipeline = rules::PipelineCompileContext {
                pipeline_order: settings.routing_pipeline_order,
                pinned_len,
                global_site_len,
                app_scoped_site_rules: &settings.browser_site_rules,
            };
            let maybe_yaml = rules::runtime_for_ingress_with_pipeline(
                raw,
                &ordinary,
                &eligible,
                id,
                core_ingress,
                &secondary_views,
                pipeline,
            )?;
            let default_for_rev = default_outbound.unwrap_or_default();
            let receipt = AppliedRules {
                profile: id.into(),
                source_digest: digest(raw),
                rules_revision: effective_applied_revision(
                    settings.desktop_application_proxy_mode,
                    &app_rules,
                    &default_for_rev,
                    &settings.browser_site_rules,
                    settings.routing_pipeline_order,
                )?,
                capture_generation,
                loopback_ingress,
            };
            match maybe_yaml {
                Some(yaml) if yaml != ordinary => (Some(yaml), Some(receipt)),
                _ => (None, None),
            }
        } else {
            (None, None)
        };
        Ok(Self {
            ordinary,
            rule_tun,
            receipt,
        })
    }

    pub(super) fn selected(&self, mode: &str, tun: bool) -> &str {
        if self.applies(mode, tun)
            && let Some(yaml) = &self.rule_tun
        {
            return yaml;
        }
        &self.ordinary
    }

    pub(super) fn receipt(&self, mode: &str, tun: bool) -> Option<AppliedRules> {
        self.receipt
            .as_ref()
            .filter(|_| self.applies(mode, tun))
            .cloned()
    }

    pub(super) fn applies(&self, mode: &str, tun: bool) -> bool {
        self.receipt.as_ref().is_some_and(|receipt| {
            mode.eq_ignore_ascii_case("rule")
                && (receipt.loopback_ingress || tun != receipt.capture_generation.is_some())
        })
    }

    pub(super) fn preview(&self, settings: &Settings) -> &str {
        self.selected(&settings.run_mode, settings.proxy_mode == ProxyMode::Tun)
    }
}

pub(super) async fn validate_staged_application_rules_with(
    payload: &ProfilePayload,
    validation: &super::ValidationContext,
    runtime: &Path,
    private: bool,
) -> Result<()> {
    if let Some(yaml) = &payload.rule_tun {
        let tun = payload.receipt.as_ref().is_none_or(|receipt| {
            receipt.capture_generation.is_none() && !receipt.loopback_ingress
        });
        validation
            .validate_candidate(&live_yaml(yaml, "rule", tun)?, runtime, private)
            .await?;
    }
    Ok(())
}

pub(super) fn live_yaml(raw: &str, mode: &str, tun: bool) -> Result<String> {
    let managed = raw.starts_with(peko_client_core::config::rule_sets::MANAGED_HEADER);
    let mut yaml = rule_sets::parse_payload(raw, managed)?;
    yaml["mode"] = mode.into();
    yaml["tun"]["enable"] = tun.into();
    rule_sets::emit_payload(&yaml, managed)
}

pub(super) fn normalize_windows_win32_path(path: &str) -> Result<String> {
    let trimmed = path.trim();
    let converted = if let Some(unc) = trimmed.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed).to_owned()
    }
    .replace('/', r"\");
    if let Some(unc) = converted.strip_prefix(r"\\") {
        let mut parts = unc.split('\\');
        let (Some(server), Some(share)) = (parts.next(), parts.next()) else {
            bail!("此映像路径无法与 Windows 进程路径对应");
        };
        ensure!(
            !server.is_empty()
                && !share.is_empty()
                && !matches!(server, "." | "..")
                && !matches!(share, "." | ".."),
            "此映像路径无法与 Windows 进程路径对应"
        );
        let mut has_leaf = false;
        for segment in parts {
            ensure!(
                !segment.is_empty() && !matches!(segment, "." | ".."),
                "此映像路径无法与 Windows 进程路径对应"
            );
            has_leaf = true;
        }
        ensure!(has_leaf, "此映像路径无法与 Windows 进程路径对应");
        return Ok(converted);
    }
    ensure!(
        matches!(
            converted.as_bytes(),
            [drive, b':', b'\\', rest @ ..] if drive.is_ascii_alphabetic() && !rest.is_empty()
        ),
        "此映像路径无法与 Windows 进程路径对应"
    );
    for segment in converted[3..].split('\\') {
        ensure!(
            !segment.is_empty() && !matches!(segment, "." | ".."),
            "此映像路径无法与 Windows 进程路径对应"
        );
    }
    Ok(converted)
}

#[cfg(any(windows, test))]
pub(super) fn is_windows_apps_exe(path: &str) -> bool {
    crate::engine::running_processes::is_windows_apps_path(path)
        && path.to_ascii_lowercase().ends_with(".exe")
}

#[cfg(windows)]
fn has_pe_mz_header(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && magic == *b"MZ"
}

fn canonical_image(path: &str) -> Result<String> {
    let path_obj = Path::new(path);
    ensure!(path_obj.is_absolute(), "请选择本机可执行文件的完整路径");
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetBinaryTypeW;

        const ERROR_ACCESS_DENIED: i32 = 5;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        const ERROR_CANT_ACCESS_FILE: i32 = 1920;

        let canonical = match std::fs::canonicalize(path_obj) {
            Ok(canonical) => canonical,
            Err(io_err) => {
                let restricted = matches!(io_err.kind(), std::io::ErrorKind::PermissionDenied)
                    || io_err.raw_os_error() == Some(ERROR_CANT_ACCESS_FILE);
                if restricted
                    && let Ok(normalized) = normalize_windows_win32_path(path)
                    && normalized.to_ascii_lowercase().ends_with(".exe")
                {
                    let reparse_exists = std::fs::symlink_metadata(path_obj).is_ok();
                    let live_windows_app = is_windows_apps_exe(&normalized)
                        && crate::engine::running_processes::list_running_processes()
                            .iter()
                            .any(|proc| proc.path.eq_ignore_ascii_case(&normalized));
                    if reparse_exists || live_windows_app {
                        return Ok(normalized);
                    }
                }
                return Err(
                    anyhow::Error::new(io_err).context("无法打开所选应用，请重新选择可执行文件")
                );
            }
        };
        let metadata = canonical.metadata()?;
        ensure!(metadata.is_file(), "请选择可执行文件");
        let raw_str = canonical.to_str().context("应用路径无法表示为文本")?;
        let normalized = normalize_windows_win32_path(raw_str)?;
        let wide: Vec<_> = canonical.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut kind = 0;
        // SAFETY: `canonicalize` succeeded, so `canonical` has no embedded NUL.
        // The NUL-terminated UTF-16 buffer and writable `DWORD` outlive the call.
        let binary_ok = unsafe { GetBinaryTypeW(wide.as_ptr(), &mut kind) } != 0;
        let last_err = (!binary_ok)
            .then(|| std::io::Error::last_os_error().raw_os_error())
            .flatten();
        if binary_ok
            || has_pe_mz_header(&canonical)
            || is_windows_apps_exe(&normalized)
            || (matches!(
                last_err,
                Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_CANT_ACCESS_FILE)
            ) && normalized.to_ascii_lowercase().ends_with(".exe"))
        {
            return Ok(normalized);
        }
        bail!("请选择可启动的 Windows 可执行映像");
    }
    #[cfg(not(windows))]
    {
        let canonical =
            std::fs::canonicalize(path_obj).context("无法打开所选应用，请重新选择可执行文件")?;
        let metadata = canonical.metadata()?;
        ensure!(metadata.is_file(), "请选择可执行文件");
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                metadata.permissions().mode() & 0o111 != 0,
                "所选文件缺少执行权限"
            );
        }
        Ok(canonical
            .to_str()
            .context("应用路径无法表示为文本")?
            .to_owned())
    }
}

fn canonical_directory(path: &str) -> Result<String> {
    let path = Path::new(path);
    ensure!(path.is_absolute(), "请选择本机目录的完整路径");
    let canonical = std::fs::canonicalize(path).context("无法打开所选匹配目录，请重新选择")?;
    let metadata = canonical.metadata()?;
    ensure!(metadata.is_dir(), "匹配目录必须是一个文件夹");
    let path = canonical.to_str().context("匹配目录路径无法表示为文本")?;
    #[cfg(windows)]
    {
        if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
            return Ok(format!(r"\\{unc}").trim_end_matches('\\').to_owned());
        }
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        ensure!(
            matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()),
            "此目录路径无法与 Windows 进程路径对应"
        );
        Ok(path.trim_end_matches('\\').to_owned())
    }
    #[cfg(not(windows))]
    Ok(if path == "/" {
        path.to_owned()
    } else {
        path.trim_end_matches('/').to_owned()
    })
}

fn digest(raw: &str) -> String {
    peko_client_core::file_hash::hex(Sha256::digest(raw.as_bytes()))
}

fn revision(rules: &[Rule], default_outbound: &DefaultOutbound) -> Result<String> {
    let bytes = if default_outbound.is_default() {
        serde_json::to_vec(rules)?
    } else {
        serde_json::to_vec(&(rules, default_outbound))?
    };
    Ok(peko_client_core::file_hash::hex(Sha256::digest(bytes)))
}

fn effective_applied_revision(
    proxy_mode: rules::ApplicationProxyMode,
    rules: &[Rule],
    default_outbound: &DefaultOutbound,
    browser_site_rules: &[BrowserSiteRule],
    pipeline_order: RoutingPipelineOrder,
) -> Result<String> {
    let enabled_app_sites: Vec<&BrowserSiteRule> = browser_site_rules
        .iter()
        .filter(|rule| {
            rule.enabled
                && matches!(&rule.scope, SiteRuleScope::App { app } if !app.trim().is_empty())
        })
        .collect();
    let bytes = serde_json::to_vec(&(
        proxy_mode,
        rules,
        default_outbound,
        enabled_app_sites,
        pipeline_order,
    ))?;
    Ok(peko_client_core::file_hash::hex(Sha256::digest(bytes)))
}

async fn probe_loopback_ingress_binary(core: &Path) -> Option<bool> {
    if !core.is_file() {
        return None;
    }
    let mut command = Engine::validation_for_core(core);
    command
        .arg("--capabilities")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = command.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let stderr = child.stderr.take()?;
    let (status, out_bytes, _) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::try_join!(child.wait(), capture_output(stdout), capture_output(stderr))
    })
    .await
    .ok()?
    .ok()?;
    if !status.success() {
        return Some(false);
    }
    let parsed: VersionCapabilities = serde_json::from_slice(&out_bytes).ok()?;
    Some(
        parsed
            .capabilities
            .iter()
            .any(|cap| cap == CAPABILITY_LOCAL_APP_LOOPBACK_INGRESS),
    )
}

pub(crate) fn load_secondary_profiles(
    store: &Store,
    profiles: Option<&[Profile]>,
    current_id: &str,
    filter: Option<&BTreeSet<String>>,
) -> Vec<(String, String, String)> {
    if filter.is_some_and(BTreeSet::is_empty) {
        return Vec::new();
    }
    let loaded;
    let list = match profiles {
        Some(slice) => slice,
        None => {
            loaded = store.profiles().unwrap_or_default();
            loaded.as_slice()
        }
    };
    let mut result = Vec::new();
    for profile in list {
        if profile.id == current_id {
            continue;
        }
        if let Some(allowed) = filter
            && !allowed.contains(&profile.id)
        {
            continue;
        }
        if let Ok(path) = store.profile_path(&profile.id)
            && let Ok(raw) = read_profile(&path)
        {
            result.push((profile.id.clone(), profile.name.clone(), raw));
        }
    }
    result
}

impl Engine {
    pub(super) fn managed_capture_generation(&self) -> Option<uuid::Uuid> {
        #[cfg(windows)]
        {
            self.windows_capture_launch
                .as_ref()
                .map(|launch| launch.generation())
                .or_else(|| self.capture.managed_generation())
        }
        #[cfg(not(windows))]
        None
    }

    pub fn loopback_ingress_supported(&self) -> bool {
        self.runtime_receipt
            .lock()
            .expect("runtime config receipt")
            .loopback_ingress_supported
    }

    pub(super) fn set_loopback_ingress_supported(&self, supported: bool) {
        self.runtime_receipt
            .lock()
            .expect("runtime config receipt")
            .loopback_ingress_supported = supported;
    }

    pub(super) fn update_loopback_ingress_from_capabilities(
        &self,
        caps: &VersionCapabilities,
    ) -> bool {
        let supported = caps
            .capabilities
            .iter()
            .any(|cap| cap == CAPABILITY_LOCAL_APP_LOOPBACK_INGRESS);
        self.set_loopback_ingress_supported(supported);
        supported
    }

    pub(super) async fn refresh_loopback_ingress_from_binary(&self) -> bool {
        let core = match self.core() {
            Ok(path) => path,
            Err(_) => return self.loopback_ingress_supported(),
        };
        let Ok(meta) = std::fs::metadata(&core) else {
            return self.loopback_ingress_supported();
        };
        let len = meta.len();
        let (mtime_secs, mtime_nanos) = meta
            .modified()
            .ok()
            .and_then(|ts| ts.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or((0, 0), |dur| (dur.as_secs(), dur.subsec_nanos()));
        {
            let mut state = self.runtime_receipt.lock().expect("runtime config receipt");
            if let Some((cached_path, cached_len, cached_secs, cached_nanos, cached_supported)) =
                &state.probed_binary
                && *cached_path == core
                && *cached_len == len
                && *cached_secs == mtime_secs
                && *cached_nanos == mtime_nanos
            {
                let supported = *cached_supported;
                state.loopback_ingress_supported = supported;
                return supported;
            }
        }
        if let Some(supported) = probe_loopback_ingress_binary(&core).await {
            let mut state = self.runtime_receipt.lock().expect("runtime config receipt");
            state.loopback_ingress_supported = supported;
            state.probed_binary = Some((core, len, mtime_secs, mtime_nanos, supported));
            supported
        } else {
            self.loopback_ingress_supported()
        }
    }

    pub(super) fn desktop_rule_ingress(&self) -> RuleIngress {
        if let Some(generation) = self.managed_capture_generation() {
            RuleIngress::Capture(generation)
        } else if self.desktop_qualified() {
            if self.loopback_ingress_supported() {
                RuleIngress::TunAndLoopback
            } else {
                RuleIngress::Tun
            }
        } else {
            RuleIngress::Unavailable
        }
    }

    pub(super) fn runtime_receipt(&self) -> Option<RuntimeReceipt> {
        self.runtime_receipt
            .lock()
            .expect("runtime config receipt")
            .receipt
            .clone()
    }

    pub(super) fn set_runtime_receipt(&self, receipt: Option<RuntimeReceipt>) {
        self.runtime_receipt
            .lock()
            .expect("runtime config receipt")
            .receipt = receipt;
    }

    pub(super) fn desktop_qualified(&self) -> bool {
        #[cfg(test)]
        return self.test_desktop.as_ref().is_some_and(|f| f.qualified);
        #[cfg(not(test))]
        true
    }

    /// Disarming is a flag change. Only arming can require a different rule table.
    pub(super) async fn transition_application_ingress(
        &self,
        current: &ConfigStatus,
        mode: &str,
        tun: bool,
    ) -> Result<bool> {
        let managed = self.managed_capture_generation().is_some();
        let loopback = !managed && self.desktop_qualified() && self.loopback_ingress_supported();
        if !(self.desktop_qualified() || managed)
            || self.settings.claude_protection.is_some()
            || (!loopback && tun == managed)
            || !mode.eq_ignore_ascii_case("rule")
            || (current.mode.eq_ignore_ascii_case("rule") && current.tun.enable == tun)
        {
            return Ok(false);
        }
        let id = self
            .settings
            .active_profile
            .as_deref()
            .context("未选择订阅")?;
        let previous_receipt = self.runtime_receipt();
        if previous_receipt
            .as_ref()
            .is_some_and(|receipt| receipt.rules.is_none())
            && !rules::is_active_for_settings(&self.settings, id)
            && !has_enabled_app_scoped_site_rules(&self.settings)
        {
            return Ok(false);
        }
        ensure!(self.profiles.iter().any(|p| p.id == id), "订阅不存在");
        let raw = super::read_profile(&self.store.profile_path(id)?)?;
        let payload = self.profile_payload(&raw, &self.settings, id)?;
        let path = self.store.runtime().join("config.yaml");
        let saved = read_runtime_config(&path)?;
        let previous = live_yaml(&saved, &current.mode, current.tun.enable)?;
        let selected = payload.selected(mode, tun);
        let next_rules = payload.receipt(mode, tun);
        if previous_receipt
            .as_ref()
            .is_some_and(|receipt| receipt.matches(&saved))
            && same_application_table(&saved, selected)?
        {
            self.set_runtime_receipt(Some(RuntimeReceipt::new(&saved, next_rules)));
            return Ok(false);
        }
        let next = live_yaml(selected, mode, tun)?;
        self.validate(&next).await?;
        let selectors = self.api.selector_choices().await?;
        let starting_tun = tun && !current.tun.enable;
        let changed = async {
            self.reload_application_ingress(&next, mode, tun, starting_tun, &selectors)
                .await?;
            atomic_write(&path, next.as_bytes())
        }
        .await;
        if let Err(error) = changed {
            let rollback = self
                .reload_application_ingress(
                    &previous,
                    &current.mode,
                    current.tun.enable,
                    false,
                    &selectors,
                )
                .await;
            let raw = format!(
                "{error:#}; rollback={}",
                rollback
                    .as_ref()
                    .err()
                    .map_or_else(|| "ok".to_owned(), |e| format!("{e:#}"))
            );
            let sanitized = peko_client_core::support::sanitize_single_line_detail(
                &raw,
                &[&self.settings.secret],
                true,
                600,
            );
            if !sanitized.is_empty() {
                append(
                    &self.logs,
                    format!("[客户端] 保存应用规则失败（transition_reload）：{sanitized}"),
                );
            }
            peko_client_core::support::record_client_event(
                &self.store.root,
                "error",
                "transition_application_ingress",
                "reload",
                &raw,
                &[&self.settings.secret],
            );
            if let Err(restore) = rollback {
                self.set_runtime_receipt(None);
                return Err(
                    error.context(format!("应用规则切换失败，运行配置恢复失败：{restore:#}"))
                );
            }
            return Err(error.context("应用规则切换失败，已恢复原配置"));
        }
        self.set_runtime_receipt(Some(RuntimeReceipt::new(&next, next_rules)));
        Ok(true)
    }

    pub(super) async fn validate_staged_application_rules(
        &self,
        payload: &ProfilePayload,
        private: bool,
    ) -> Result<()> {
        validate_staged_application_rules_with(
            payload,
            &self.validation_context(),
            &self.store.runtime(),
            private,
        )
        .await
    }

    async fn reload_application_ingress(
        &self,
        yaml: &str,
        mode: &str,
        tun: bool,
        starting_tun: bool,
        selections: &BTreeMap<Text, Text>,
    ) -> Result<()> {
        self.api.reload_for_tun(yaml, starting_tun).await?;
        self.healthy().await?;
        self.check_application_ingress(mode, tun).await?;
        self.api.restore_selector_choices(selections).await
    }

    pub(super) async fn check_application_ingress(&self, mode: &str, tun: bool) -> Result<()> {
        let status: Value = self.api.get("configs").await?;
        ensure!(
            status["mode"]
                .as_str()
                .is_some_and(|live| live.eq_ignore_ascii_case(mode))
                && status["tun"]["enable"].as_bool() == Some(tun),
            "内核未应用候选模式"
        );
        Ok(())
    }

    pub fn supports_desktop_application_rules_document(&self) -> bool {
        !self.is_remote() || self.remote_desktop_documents
    }

    pub async fn list_running_processes(&self) -> Result<Vec<crate::engine::RunningProcess>> {
        if let Some(remote) = &self.remote {
            return remote.request(ControlCommand::ListRunningProcesses).await;
        }
        tokio::task::spawn_blocking(crate::engine::running_processes::list_running_processes)
            .await
            .context("列举运行中进程失败")
    }

    pub async fn desktop_application_rules_document(
        &self,
        profile: &str,
    ) -> Result<DesktopApplicationRulesDocument> {
        if let Some(remote) = &self.remote {
            ensure!(
                self.remote_desktop_documents,
                "请更新桌面后台以管理应用规则"
            );
            let doc: DesktopApplicationRulesDocument = remote
                .request(ControlCommand::DesktopApplicationRulesDocument {
                    profile: profile.into(),
                })
                .await?;
            self.set_loopback_ingress_supported(doc.loopback_ingress_supported);
            return Ok(doc);
        }
        let is_global = profile == rules::GLOBAL_PROFILE_ID;
        let base_profile_id = if is_global {
            self.settings
                .active_profile
                .as_deref()
                .or_else(|| self.profiles.first().map(|p| p.id.as_str()))
        } else {
            Some(profile)
        };
        let raw = match base_profile_id {
            Some(base_id) => self.rule_source(base_id)?.1,
            None => "proxies: []\nrules: []\n".to_owned(),
        };
        let rules = self
            .settings
            .desktop_application_rules
            .get(profile)
            .map(|r| r.as_ref().clone())
            .unwrap_or_default();
        let default_outbound = self
            .settings
            .desktop_application_default_outbound
            .get(profile)
            .cloned()
            .unwrap_or_default();
        let rules_revision = revision(&rules, &default_outbound)?;
        let source_digest = digest(&raw);
        let capture_generation = self.managed_capture_generation();
        if self.running() {
            if let Ok(caps) = self.api.version_capabilities().await {
                self.update_loopback_ingress_from_capabilities(&caps);
            }
        } else if !self.has_test_desktop() {
            self.refresh_loopback_ingress_from_binary().await;
        }
        let (pinned_site_rules_count, global_site_rules_count, app_site_rules_count) =
            site_rule_scope_counts(&self.settings.browser_site_rules);
        let loopback_ingress_supported = self.loopback_ingress_supported();
        let active_matches = if is_global {
            self.settings.active_profile.is_some()
        } else {
            self.settings.active_profile.as_deref() == Some(profile)
        };
        let status = if !self.desktop_qualified() && capture_generation.is_none() {
            Status::Unqualified
        } else if self.settings.claude_protection.is_some() {
            Status::Protected
        } else if self.settings.desktop_application_proxy_mode == rules::ApplicationProxyMode::Off {
            Status::Disabled
        } else if !self.running() {
            Status::Stopped
        } else if !active_matches {
            Status::InactiveProfile
        } else {
            let active_id = self.settings.active_profile.as_deref().unwrap_or(profile);
            let live: ConfigStatus = self.api.get("configs").await?;
            let require_tun = capture_generation.is_some() || !loopback_ingress_supported;
            if require_tun && live.tun.enable == capture_generation.is_some() {
                Status::TunRequired
            } else if !live.mode.eq_ignore_ascii_case("rule") {
                Status::RuleModeRequired
            } else if !rules::is_active_for_settings(&self.settings, active_id)
                && app_site_rules_count == 0
            {
                Status::NoRules
            } else {
                let (eff_rules, eff_default) =
                    rules::effective_rules_and_default(&self.settings, active_id);
                let eff_revision = effective_applied_revision(
                    self.settings.desktop_application_proxy_mode,
                    &eff_rules,
                    &eff_default.unwrap_or_default(),
                    &self.settings.browser_site_rules,
                    self.settings.routing_pipeline_order,
                )?;
                let expect_loopback = capture_generation.is_none() && loopback_ingress_supported;
                if !self
                    .runtime_receipt()
                    .and_then(|receipt| receipt.rules)
                    .is_some_and(|r| {
                        r.profile == active_id
                            && r.source_digest == source_digest
                            && r.rules_revision == eff_revision
                            && r.capture_generation == capture_generation
                            && r.loopback_ingress == expect_loopback
                    })
                {
                    Status::RuntimeUnconfirmed
                } else {
                    Status::Applied
                }
            }
        };
        let lb_groups = base_profile_id
            .and_then(|base_id| self.settings.load_balance_groups.get(base_id))
            .map_or(&[][..], Vec::as_slice);
        let exclude_id = if is_global { "" } else { profile };
        let loaded_secondary = load_secondary_profiles(
            &self.store,
            Some(self.profiles.as_slice()),
            exclude_id,
            None,
        );
        let secondary_views: Vec<SecondaryProfile<'_>> = loaded_secondary
            .iter()
            .map(|(sec_id, sec_name, sec_raw)| SecondaryProfile {
                id: sec_id.as_str(),
                name: sec_name.as_str(),
                raw: sec_raw.as_str(),
            })
            .collect();
        Ok(DesktopApplicationRulesDocument {
            profile: profile.into(),
            source_digest,
            applied_rules_revision: (status == Status::Applied).then(|| rules_revision.clone()),
            rules_revision,
            rules,
            default_target: default_outbound.target,
            default_reject_missing: default_outbound.reject_missing,
            default_route_mode: default_outbound.route_mode,
            targets: rules::targets_with_context(&raw, lb_groups, &secondary_views)?,
            status,
            loopback_ingress_supported,
            routing_pipeline_order: self.settings.routing_pipeline_order,
            pinned_site_rules_count,
            global_site_rules_count,
            app_site_rules_count,
            proxy_mode: self.settings.desktop_application_proxy_mode,
        })
    }

    pub async fn save_desktop_application_rules(
        &mut self,
        change: DesktopApplicationRulesChange,
    ) -> Result<Option<DesktopApplicationRulesReceipt>> {
        if let Some(remote) = &self.remote {
            ensure!(
                self.remote_desktop_documents,
                "请更新桌面后台以管理应用规则"
            );
            return remote
                .request(ControlCommand::DesktopApplicationRules { change })
                .await;
        }
        let mut stage: &'static str = "precheck";
        let result = self
            .save_desktop_application_rules_local(change, &mut stage)
            .await;
        match &result {
            Ok(_) => {
                append(&self.logs, "[客户端] 应用规则已保存并应用");
            }
            Err(error) => {
                let raw = format!("{error:#}");
                let sanitized = peko_client_core::support::sanitize_single_line_detail(
                    &raw,
                    &[&self.settings.secret],
                    true,
                    600,
                );
                if !sanitized.is_empty() {
                    append(
                        &self.logs,
                        format!("[客户端] 保存应用规则失败（{stage}）：{sanitized}"),
                    );
                }
                peko_client_core::support::record_client_event(
                    &self.store.root,
                    "error",
                    "save_desktop_application_rules",
                    stage,
                    &raw,
                    &[&self.settings.secret],
                );
            }
        }
        result
    }

    async fn save_desktop_application_rules_local(
        &mut self,
        mut change: DesktopApplicationRulesChange,
        stage: &mut &'static str,
    ) -> Result<Option<DesktopApplicationRulesReceipt>> {
        *stage = "precheck";
        self.settings.require_mutable()?;
        ensure!(
            self.desktop_qualified() || self.managed_capture_generation().is_some(),
            "请更新到已验证本平台 TUN 应用分流的内核及客户端"
        );
        let id = &change.profile;
        let is_global = id == rules::GLOBAL_PROFILE_ID;
        let base_profile_id = if is_global {
            self.settings
                .active_profile
                .clone()
                .or_else(|| self.profiles.first().map(|p| p.id.clone()))
        } else {
            Some(id.clone())
        };
        *stage = "source_load";
        let (raw_profile, source_raw) = match base_profile_id.as_deref() {
            Some(base_id) => {
                let (_, extended) = self.rule_source(base_id)?;
                let raw_profile = super::read_profile(&self.store.profile_path(base_id)?)?;
                (Some(raw_profile), extended)
            }
            None => (None, "proxies: []\nrules: []\n".to_owned()),
        };
        let old = self
            .settings
            .desktop_application_rules
            .get(id)
            .map_or(&[][..], |r| r.as_slice());
        let old_default = self
            .settings
            .desktop_application_default_outbound
            .get(id)
            .cloned()
            .unwrap_or_default();
        *stage = "conflict_check";
        ensure!(
            change.expected_source_digest == digest(&source_raw),
            "订阅已刷新，请重新检查应用规则"
        );
        ensure!(
            change.expected_rules_revision == revision(old, &old_default)?,
            "应用规则已被另一客户端修改，请刷新后重试"
        );
        *stage = "validate_rules";
        rules::validate(&change.rules)?;
        let next_default = DefaultOutbound {
            target: change.default_target.clone(),
            reject_missing: change.default_reject_missing,
            route_mode: change.default_route_mode,
        };
        rules::validate_default_outbound(&next_default)?;
        *stage = "canonicalize_path";
        for rule in &mut change.rules {
            let known_image = old
                .iter()
                .any(|existing| existing.image_path == rule.image_path);
            match rule.match_mode {
                rules::MatchMode::ExactPath => {
                    if !known_image && rules::absolute_image_path(&rule.image_path) {
                        rule.image_path = canonical_image(&rule.image_path)?;
                    }
                }
                rules::MatchMode::DirectoryImage => {
                    if let Some(dir) = rule.match_directory.as_mut() {
                        let known_dir = old.iter().any(|existing| {
                            existing.match_directory.as_deref() == Some(dir.as_str())
                        });
                        if !known_dir {
                            *dir = canonical_directory(dir)?;
                        }
                    }
                    if !known_image
                        && rules::absolute_image_path(&rule.image_path)
                        && let Ok(resolved) = canonical_image(&rule.image_path)
                    {
                        rule.image_path = resolved;
                    }
                }
                rules::MatchMode::ProcessName => {}
            }
        }
        *stage = "validate_rules";
        rules::validate(&change.rules)?;
        let normalized_default = if next_default.is_follow() {
            DefaultOutbound::default()
        } else {
            next_default
        };
        let receipt = DesktopApplicationRulesReceipt {
            profile: id.clone(),
            source_digest: change.expected_source_digest,
            rules_revision: revision(&change.rules, &normalized_default)?,
            rules: change.rules.clone(),
            default_target: normalized_default.target.clone(),
            default_reject_missing: normalized_default.reject_missing,
            default_route_mode: normalized_default.route_mode,
        };
        let active_profile_before = self.settings.active_profile.clone();
        let active_affected = active_profile_before
            .as_deref()
            .is_some_and(|active| is_global || active == id);
        let prev_effective = active_profile_before
            .as_deref()
            .filter(|_| active_affected)
            .map(|active| rules::effective_rules_and_default(&self.settings, active));
        let close_connections = change.close_connections;
        let mut settings = self.settings.clone();
        if change.rules.is_empty() {
            settings.desktop_application_rules.remove(id);
        } else {
            settings
                .desktop_application_rules
                .insert(id.clone(), Arc::new(change.rules));
        }
        if normalized_default.is_follow() {
            settings.desktop_application_default_outbound.remove(id);
        } else {
            settings
                .desktop_application_default_outbound
                .insert(id.clone(), normalized_default);
        }
        settings.validate()?;
        *stage = "compile_payload";
        let mut transaction = crate::profile_transaction::Transaction::new(&self.store.root)?;
        transaction.stage(
            &self.store.root.join("settings.json"),
            &serde_json::to_vec_pretty(&settings)?,
        )?;
        if let Some(compile_id) = base_profile_id.as_deref() {
            let raw_profile = raw_profile.as_deref().unwrap_or("");
            let payload = self.profile_payload(raw_profile, &settings, compile_id)?;
            let active = if is_global {
                self.settings.active_profile.clone()
            } else {
                self.settings
                    .active_profile
                    .clone()
                    .filter(|active| active == id)
            };
            *stage = "commit_and_reload";
            self.commit_profile(transaction, &payload, active.as_deref())
                .await?;
        } else {
            *stage = "commit_and_reload";
            transaction.commit()?;
        }
        self.settings = settings;
        self.invalidate_views();
        if self.running()
            && close_connections
            && let Some((old_eff_rules, old_eff_default)) = prev_effective
            && let Some(active) = active_profile_before.as_deref()
        {
            let (new_eff_rules, new_eff_default) =
                rules::effective_rules_and_default(&self.settings, active);
            self.close_affected_application_connections(
                &old_eff_rules,
                old_eff_default.as_ref(),
                &new_eff_rules,
                new_eff_default.as_ref(),
            )
            .await;
        }
        Ok(Some(receipt))
    }

    pub(super) async fn close_affected_application_connections(
        &self,
        old_rules: &[Rule],
        old_default: Option<&DefaultOutbound>,
        new_rules: &[Rule],
        new_default: Option<&DefaultOutbound>,
    ) {
        let old_norm = old_default.cloned().unwrap_or_default();
        let new_norm = new_default.cloned().unwrap_or_default();
        let default_changed = old_norm != new_norm;
        let changed_rules = changed_desktop_rules(old_rules, new_rules);
        if !default_changed && changed_rules.is_empty() {
            return;
        }
        let Ok(conns) = self.api.get::<Connections>("connections").await else {
            return;
        };
        for conn in conns.connections {
            let affected = default_changed
                || changed_rules
                    .iter()
                    .any(|rule| rule_matches_connection(rule, &conn.metadata));
            if affected {
                let _ = self.api.close_connection(&conn.id).await;
            }
        }
    }

    pub(super) async fn close_connections_for_pipeline_order_change(
        &self,
        old_order: RoutingPipelineOrder,
        new_order: RoutingPipelineOrder,
    ) {
        if !self.running() || old_order == new_order {
            return;
        }
        let Ok(conns) = self.api.get::<Connections>("connections").await else {
            return;
        };
        let (eff_rules, eff_default) = self.settings.active_profile.as_deref().map_or_else(
            || (Vec::new(), None),
            |id| rules::effective_rules_and_default(&self.settings, id),
        );
        let default_competes_with_global = eff_default.as_ref().is_some_and(|d| !d.is_follow())
            && (old_order == RoutingPipelineOrder::AppDefaultBeforeGlobalSite
                || new_order == RoutingPipelineOrder::AppDefaultBeforeGlobalSite);
        let enabled_app_names: Vec<&str> = self
            .settings
            .browser_site_rules
            .iter()
            .filter_map(|rule| match (rule.enabled, &rule.scope) {
                (true, SiteRuleScope::App { app }) => {
                    let trimmed = app.trim();
                    (!trimmed.is_empty()).then_some(trimmed)
                }
                _ => None,
            })
            .collect();
        let global_site_raws: Vec<&str> = self
            .settings
            .browser_site_rules
            .iter()
            .filter(|rule| rule.enabled && matches!(rule.scope, SiteRuleScope::Global))
            .map(|rule| rule.rule.as_str())
            .collect();
        for conn in conns.connections {
            let host = connection_effective_host(&conn);
            let affected = default_competes_with_global
                || eff_rules
                    .iter()
                    .any(|rule| rule_matches_connection(rule, &conn.metadata))
                || enabled_app_names
                    .iter()
                    .any(|app| connection_matches_app_scope(&conn.metadata, app))
                || (!host.is_empty()
                    && global_site_raws
                        .iter()
                        .any(|raw| rule_matches_connection_host(raw, host)));
            if affected {
                let _ = self.api.close_connection(&conn.id).await;
            }
        }
    }
}

fn is_windows_style_path(path: &str) -> bool {
    let trimmed = path.trim();
    trimmed.starts_with(r"\\")
        || matches!(
            trimmed.as_bytes(),
            [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic()
        )
}

fn canonicalize_if_possible(path: &str) -> String {
    let p = Path::new(path);
    if let Ok(canon) = std::fs::canonicalize(p) {
        return canon.to_string_lossy().into_owned();
    }
    if let (Some(parent), Some(name)) = (p.parent(), p.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return canon_parent.join(name).to_string_lossy().into_owned();
    }
    path.to_owned()
}

fn normalize_path_for_compare(path: &str) -> String {
    let trimmed = path.trim();
    if is_windows_style_path(trimmed) {
        let converted = normalize_windows_win32_path(trimmed).unwrap_or_else(|_| {
            trimmed
                .strip_prefix(r"\\?\")
                .unwrap_or(trimmed)
                .replace('/', r"\")
        });
        let trimmed_sep = converted.trim_end_matches('\\');
        if trimmed_sep.is_empty() {
            converted.to_ascii_lowercase()
        } else {
            trimmed_sep.to_ascii_lowercase()
        }
    } else if trimmed == "/" {
        "/".to_owned()
    } else {
        let resolved = canonicalize_if_possible(trimmed);
        let normalized = resolved.trim_end_matches('/');
        if cfg!(target_os = "macos") {
            normalized.to_ascii_lowercase()
        } else {
            normalized.to_owned()
        }
    }
}

fn strip_app_suffix(segment: &str) -> Option<&str> {
    if segment.len() > 4 && segment.as_bytes()[segment.len() - 4..].eq_ignore_ascii_case(b".app") {
        Some(&segment[..segment.len() - 4])
    } else {
        None
    }
}

fn name_matches_app(candidate: &str, app: &str, app_stem: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.eq_ignore_ascii_case(app) || trimmed.eq_ignore_ascii_case(app_stem) {
        return true;
    }
    strip_app_suffix(trimmed)
        .is_some_and(|stem| stem.eq_ignore_ascii_case(app) || stem.eq_ignore_ascii_case(app_stem))
}

pub(crate) fn connection_matches_app_scope(metadata: &Metadata, app: &str) -> bool {
    let app = app.trim();
    if app.is_empty() {
        return false;
    }
    let app_stem = strip_app_suffix(app).unwrap_or(app);
    if name_matches_app(metadata.process.as_ref(), app, app_stem) {
        return true;
    }
    if !metadata.process_path.trim().is_empty() {
        let image = rules::image_name(&metadata.process_path);
        if name_matches_app(image, app, app_stem) {
            return true;
        }
        if rules::macos_app_bundle_name(&metadata.process_path)
            .is_some_and(|bundle| name_matches_app(bundle, app, app_stem))
        {
            return true;
        }
    }
    false
}

pub(super) fn connection_effective_host(conn: &Connection) -> &str {
    if !conn.metadata.host.is_empty() {
        conn.metadata.host.as_ref()
    } else if !conn.metadata.sniff_host.is_empty() {
        conn.metadata.sniff_host.as_ref()
    } else {
        conn.metadata.destination_ip.as_ref()
    }
}

fn rule_matcher_identity(rule: &Rule) -> (u8, String) {
    match rule.match_mode {
        rules::MatchMode::ExactPath => (0, normalize_path_for_compare(&rule.image_path)),
        rules::MatchMode::DirectoryImage => {
            let dir = rule
                .match_directory
                .as_deref()
                .map(normalize_path_for_compare)
                .unwrap_or_default();
            let img = rules::image_name(&rule.image_path).to_ascii_lowercase();
            (1, format!("{dir}\0{img}"))
        }
        rules::MatchMode::ProcessName => {
            (2, rules::image_name(&rule.image_path).to_ascii_lowercase())
        }
    }
}

fn rule_routing_equal(left: &Rule, right: &Rule) -> bool {
    left.match_mode == right.match_mode
        && left.image_path == right.image_path
        && left.match_directory == right.match_directory
        && left.target == right.target
        && left.reject_missing == right.reject_missing
        && left.route_mode == right.route_mode
        && left.custom_rules == right.custom_rules
}

fn changed_desktop_rules<'a>(old_rules: &'a [Rule], new_rules: &'a [Rule]) -> Vec<&'a Rule> {
    let old_map: BTreeMap<(u8, String), &Rule> = old_rules
        .iter()
        .map(|rule| (rule_matcher_identity(rule), rule))
        .collect();
    let new_map: BTreeMap<(u8, String), &Rule> = new_rules
        .iter()
        .map(|rule| (rule_matcher_identity(rule), rule))
        .collect();
    let mut changed = Vec::new();
    for (key, old_rule) in &old_map {
        match new_map.get(key) {
            None => changed.push(*old_rule),
            Some(new_rule) if !rule_routing_equal(old_rule, new_rule) => {
                changed.push(*new_rule);
            }
            Some(_) => {}
        }
    }
    for (key, new_rule) in &new_map {
        if !old_map.contains_key(key) {
            changed.push(*new_rule);
        }
    }
    changed
}

pub(super) fn rule_matches_connection(rule: &Rule, metadata: &Metadata) -> bool {
    match rule.match_mode {
        rules::MatchMode::ExactPath => {
            let proc_path = metadata.process_path.trim();
            if proc_path.is_empty() {
                if let Some(bundle) = rules::macos_app_bundle_name(&rule.image_path) {
                    return connection_matches_app_scope(metadata, bundle);
                }
                return false;
            }
            let norm_proc = normalize_path_for_compare(proc_path);
            let norm_rule = normalize_path_for_compare(&rule.image_path);
            if norm_proc == norm_rule {
                return true;
            }
            if strip_app_suffix(&norm_rule).is_some() {
                return norm_proc.starts_with(&format!("{norm_rule}/"));
            }
            false
        }
        rules::MatchMode::DirectoryImage => {
            let proc_path = metadata.process_path.trim();
            if proc_path.is_empty() {
                return false;
            }
            let Some(dir) = rule.match_directory.as_deref() else {
                return false;
            };
            let norm_dir = normalize_path_for_compare(dir);
            let norm_proc = normalize_path_for_compare(proc_path);
            let proc_img = rules::image_name(proc_path);
            let rule_img = rules::image_name(&rule.image_path);
            let name_matches = if is_windows_style_path(dir)
                || is_windows_style_path(proc_path)
                || cfg!(target_os = "macos")
            {
                proc_img.eq_ignore_ascii_case(rule_img)
            } else {
                proc_img == rule_img
            };
            if !name_matches {
                return false;
            }
            let sep = if is_windows_style_path(&norm_dir) || is_windows_style_path(&norm_proc) {
                '\\'
            } else {
                '/'
            };
            norm_proc == norm_dir || norm_proc.starts_with(&format!("{norm_dir}{sep}"))
        }
        rules::MatchMode::ProcessName => {
            if !metadata.process.trim().is_empty()
                && rules::rule_matches_browser_scope(rule, metadata.process.as_ref())
            {
                return true;
            }
            let proc_path = metadata.process_path.trim();
            if proc_path.is_empty() {
                return false;
            }
            rules::rule_matches_browser_scope(rule, rules::image_name(proc_path))
                || rules::macos_app_bundle_name(proc_path)
                    .is_some_and(|bundle| rules::rule_matches_browser_scope(rule, bundle))
        }
    }
}

pub(super) fn same_application_table(left: &str, right: &str) -> Result<bool> {
    let left = peko_client_core::config::rule_sets::parse_compiled_payload(left)?;
    let right = peko_client_core::config::rule_sets::parse_compiled_payload(right)?;
    Ok(
        left["local-application-rules"] == right["local-application-rules"]
            && left["sub-rules"] == right["sub-rules"]
            && left["proxies"] == right["proxies"]
            && left["proxy-groups"] == right["proxy-groups"],
    )
}
