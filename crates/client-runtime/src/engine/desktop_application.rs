use super::*;
use crate::control::{
    DesktopApplicationRulesChange, DesktopApplicationRulesDocument, DesktopApplicationRulesReceipt,
    DesktopApplicationRulesStatus as Status,
};
use peko_client_core::api::Text;
use peko_client_core::config::multi_subscription::SecondaryProfile;
use peko_client_core::desktop_application_rules::{self as rules, DefaultOutbound, Rule};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct AppliedRules {
    profile: String,
    source_digest: String,
    rules_revision: String,
    capture_generation: Option<uuid::Uuid>,
}

#[derive(Clone)]
pub(super) struct RuntimeReceipt {
    digest: String,
    rules: Option<AppliedRules>,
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
pub(super) struct ProfilePayload {
    pub(super) ordinary: String,
    pub(super) rule_tun: Option<String>,
    receipt: Option<AppliedRules>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RuleIngress {
    Unavailable,
    Tun,
    Capture(uuid::Uuid),
}

impl ProfilePayload {
    pub(super) fn plain(ordinary: String) -> Self {
        Self {
            ordinary,
            rule_tun: None,
            receipt: None,
        }
    }

    pub(super) fn compile(
        store: &Store,
        profiles: Option<&[Profile]>,
        raw: &str,
        ordinary: String,
        settings: &Settings,
        id: &str,
        ingress: RuleIngress,
    ) -> Result<Self> {
        let (app_rules, default_outbound) = rules::effective_rules_and_default(settings, id);
        let active = ingress != RuleIngress::Unavailable
            && settings.claude_protection.is_none()
            && (!app_rules.is_empty() || default_outbound.is_some());
        let (rule_tun, receipt) = if active {
            // Keep the ordinary configuration intact, including its groups. A live
            // profile commit chooses the variant after reading the controller state.
            let mut eligible = settings.clone();
            eligible.run_mode = "rule".into();
            let (ingress, capture_generation) = match ingress {
                RuleIngress::Unavailable => unreachable!("binding requires a trusted ingress"),
                RuleIngress::Tun => (rules::Ingress::Tun, None),
                RuleIngress::Capture(generation) => {
                    (rules::Ingress::ManagedApplication, Some(generation))
                }
            };
            let referenced = rules::referenced_secondary_profiles_for_settings(settings, id);
            let loaded_secondary = load_secondary_profiles(store, profiles, id, Some(&referenced));
            let secondary_views: Vec<SecondaryProfile<'_>> = loaded_secondary
                .iter()
                .map(|(sec_id, sec_name, sec_raw)| SecondaryProfile {
                    id: sec_id.as_str(),
                    name: sec_name.as_str(),
                    raw: sec_raw.as_str(),
                })
                .collect();
            let yaml = rules::runtime_for_ingress_with_context(
                raw,
                &ordinary,
                &eligible,
                id,
                ingress,
                &secondary_views,
            )?;
            let default_for_rev = default_outbound.unwrap_or_default();
            let receipt = AppliedRules {
                profile: id.into(),
                source_digest: digest(raw),
                rules_revision: revision(&app_rules, &default_for_rev)?,
                capture_generation,
            };
            ((yaml != ordinary).then_some(yaml), Some(receipt))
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

    fn applies(&self, mode: &str, tun: bool) -> bool {
        self.receipt.as_ref().is_some_and(|receipt| {
            mode.eq_ignore_ascii_case("rule") && (tun != receipt.capture_generation.is_some())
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
        let tun = payload
            .receipt
            .as_ref()
            .is_none_or(|receipt| receipt.capture_generation.is_none());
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

fn canonical_image(path: &str) -> Result<String> {
    let path = Path::new(path);
    ensure!(path.is_absolute(), "请选择本机可执行文件的完整路径");
    let canonical =
        std::fs::canonicalize(path).context("无法打开所选应用，请重新选择可执行文件")?;
    let metadata = canonical.metadata()?;
    ensure!(metadata.is_file(), "请选择可执行文件");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o111 != 0,
            "所选文件缺少执行权限"
        );
    }
    let path = canonical.to_str().context("应用路径无法表示为文本")?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetBinaryTypeW;
        let wide: Vec<_> = canonical.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut kind = 0;
        // SAFETY: canonicalize succeeded, so this path has no embedded NUL.
        // The terminated UTF-16 buffer and the writable DWORD outlive the call.
        ensure!(
            unsafe { GetBinaryTypeW(wide.as_ptr(), &mut kind) } != 0,
            "请选择可启动的 Windows 可执行映像"
        );
        // The handle-derived extended path must match QueryFullProcessImageNameW's
        // ordinary Win32 namespace, preserving canonical component casing.
        if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
            return Ok(format!(r"\\{unc}"));
        }
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        ensure!(
            matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()),
            "此映像路径无法与 Windows 进程路径对应"
        );
        Ok(path.to_owned())
    }
    #[cfg(not(windows))]
    Ok(path.to_owned())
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

fn load_secondary_profiles(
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

    pub(super) fn desktop_rule_ingress(&self) -> RuleIngress {
        if let Some(generation) = self.managed_capture_generation() {
            RuleIngress::Capture(generation)
        } else if self.desktop_qualified() {
            RuleIngress::Tun
        } else {
            RuleIngress::Unavailable
        }
    }

    pub(super) fn runtime_receipt(&self) -> Option<RuntimeReceipt> {
        self.runtime_receipt
            .lock()
            .expect("runtime config receipt")
            .clone()
    }

    pub(super) fn set_runtime_receipt(&self, receipt: Option<RuntimeReceipt>) {
        *self.runtime_receipt.lock().expect("runtime config receipt") = receipt;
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
        if !(self.desktop_qualified() || managed)
            || self.settings.claude_protection.is_some()
            || tun == managed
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
        let (eff_rules, eff_default) = rules::effective_rules_and_default(&self.settings, id);
        if previous_receipt
            .as_ref()
            .is_some_and(|receipt| receipt.rules.is_none())
            && eff_rules.is_empty()
            && eff_default.is_none()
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
        let changed = async {
            self.reload_application_ingress(&next, mode, tun, &selectors)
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
                    &selectors,
                )
                .await;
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
        selections: &BTreeMap<Text, Text>,
    ) -> Result<()> {
        self.api.reload(yaml).await?;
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
            return remote
                .request(ControlCommand::DesktopApplicationRulesDocument {
                    profile: profile.into(),
                })
                .await;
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
        let active_matches = if is_global {
            self.settings.active_profile.is_some()
        } else {
            self.settings.active_profile.as_deref() == Some(profile)
        };
        let status = if !self.desktop_qualified() && capture_generation.is_none() {
            Status::Unqualified
        } else if self.settings.claude_protection.is_some() {
            Status::Protected
        } else if !self.running() {
            Status::Stopped
        } else if !active_matches {
            Status::InactiveProfile
        } else {
            let active_id = self.settings.active_profile.as_deref().unwrap_or(profile);
            let live: ConfigStatus = self.api.get("configs").await?;
            if live.tun.enable == capture_generation.is_some() {
                Status::TunRequired
            } else if !live.mode.eq_ignore_ascii_case("rule") {
                Status::RuleModeRequired
            } else if rules.is_empty() && default_outbound.is_follow() {
                Status::NoRules
            } else {
                let (eff_rules, eff_default) =
                    rules::effective_rules_and_default(&self.settings, active_id);
                let eff_revision = revision(&eff_rules, &eff_default.unwrap_or_default())?;
                if !self
                    .runtime_receipt()
                    .and_then(|receipt| receipt.rules)
                    .is_some_and(|r| {
                        r.profile == active_id
                            && r.source_digest == source_digest
                            && r.rules_revision == eff_revision
                            && r.capture_generation == capture_generation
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
            targets: rules::targets_with_context(&raw, lb_groups, &secondary_views)?,
            status,
        })
    }

    pub async fn save_desktop_application_rules(
        &mut self,
        mut change: DesktopApplicationRulesChange,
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
        ensure!(
            change.expected_source_digest == digest(&source_raw),
            "订阅已刷新，请重新检查应用规则"
        );
        ensure!(
            change.expected_rules_revision == revision(old, &old_default)?,
            "应用规则已被另一客户端修改，请刷新后重试"
        );
        rules::validate(&change.rules)?;
        let next_default = DefaultOutbound {
            target: change.default_target.clone(),
            reject_missing: change.default_reject_missing,
        };
        rules::validate_default_outbound(&next_default)?;
        for rule in &mut change.rules {
            let known_image = old
                .iter()
                .any(|existing| existing.image_path == rule.image_path);
            if !known_image && rules::absolute_image_path(&rule.image_path) {
                rule.image_path = canonical_image(&rule.image_path)?;
            }
            if rule.match_mode == rules::MatchMode::DirectoryImage
                && let Some(dir) = rule.match_directory.as_mut()
            {
                let known_dir = old
                    .iter()
                    .any(|existing| existing.match_directory.as_deref() == Some(dir.as_str()));
                if !known_dir {
                    *dir = canonical_directory(dir)?;
                }
            }
        }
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
        };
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
            self.commit_profile(transaction, &payload, active.as_deref())
                .await?;
        } else {
            transaction.commit()?;
        }
        self.settings = settings;
        self.invalidate_views();
        Ok(Some(receipt))
    }
}

fn same_application_table(left: &str, right: &str) -> Result<bool> {
    let left = peko_client_core::config::rule_sets::parse_compiled_payload(left)?;
    let right = peko_client_core::config::rule_sets::parse_compiled_payload(right)?;
    Ok(left["local-application-rules"] == right["local-application-rules"])
}
