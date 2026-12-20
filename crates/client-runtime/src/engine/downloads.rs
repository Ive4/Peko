//! Keep network downloads outside the shared desktop owner lock.
use super::*;
use std::future::Future;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

pub(crate) struct UpdateGate {
    slot: Arc<Semaphore>,
    cancellation: watch::Sender<u64>,
}

impl Default for UpdateGate {
    fn default() -> Self {
        let (cancellation, _) = watch::channel(0);
        Self {
            slot: Arc::new(Semaphore::new(1)),
            cancellation,
        }
    }
}

#[derive(Debug)]
pub(crate) struct UpdateJob {
    _permit: OwnedSemaphorePermit,
    cancellation: watch::Receiver<u64>,
}

pub(crate) struct SubscriptionImport {
    pub name: String,
    pub source: String,
    pub existing: Option<String>,
    pub expect_current: bool,
    pub age_key: Option<AgeSecretKey>,
}

#[derive(Clone, Debug)]
pub struct PendingSubscriptionConflict {
    pub profile_id: String,
    pub profile_name: String,
    pub source: String,
    pub conflicts: Vec<String>,
    pub download: DownloadedSubscription,
    pub age_secret_key: Option<AgeSecretKey>,
}

#[derive(Clone, Debug)]
pub enum SubscriptionUpdateOutcome {
    Updated,
    Conflict(PendingSubscriptionConflict),
}

impl UpdateGate {
    pub(crate) fn begin(&self, busy: &'static str) -> Result<UpdateJob> {
        let permit = self.slot.clone().try_acquire_owned().context(busy)?;
        Ok(UpdateJob {
            _permit: permit,
            cancellation: self.cancellation.subscribe(),
        })
    }

    pub(super) fn cancel(&self) {
        self.cancellation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }
}

impl UpdateJob {
    pub(crate) async fn download<T>(
        &mut self,
        future: impl Future<Output = Result<T>>,
        disconnected: &mut Option<watch::Receiver<bool>>,
    ) -> Result<T> {
        self.ensure_current(disconnected)?;
        tokio::select! {
            result = future => result,
            _ = self.cancellation.changed() => bail!("内核已停止，更新已取消"),
            _ = wait_for_disconnect(disconnected) => bail!("请求已断开，更新已取消"),
        }
    }

    pub(crate) fn ensure_current(
        &self,
        disconnected: &Option<watch::Receiver<bool>>,
    ) -> Result<()> {
        ensure!(
            !self.cancellation.has_changed().unwrap_or(true),
            "内核已停止，更新已取消"
        );
        ensure!(
            disconnected
                .as_ref()
                .is_none_or(|receiver| !*receiver.borrow()),
            "请求已断开，更新已取消"
        );
        Ok(())
    }
}

pub(super) async fn wait_for_disconnect(disconnected: &mut Option<watch::Receiver<bool>>) {
    match disconnected {
        Some(receiver) => {
            if !*receiver.borrow() {
                let _ = receiver.changed().await;
            }
        }
        None => std::future::pending().await,
    }
}

impl Engine {
    pub(crate) fn prepare_scheduled_subscription(
        &self,
        schedule: &mut peko_client_core::subscription::schedule::Schedule,
        now: u64,
    ) -> Result<
        Option<(
            UpdateJob,
            peko_client_core::subscription::schedule::PendingUpdate,
            Option<crate::network::DownloadPorts>,
        )>,
    > {
        if self.settings.claude_protection.is_some() {
            return Ok(None);
        }
        let Ok(job) = self.subscription_updates.begin("订阅正在更新，请稍候") else {
            return Ok(None);
        };
        let Some(profile) = schedule.next(&self.settings, &self.profiles, now) else {
            return Ok(None);
        };
        let pending =
            peko_client_core::subscription::schedule::PendingUpdate::capture(profile, &self.store)?;
        Ok(Some((
            job,
            pending,
            self.running().then_some(self.settings.download_ports()),
        )))
    }

    pub(crate) async fn download_app_update_with<T, F, Fut>(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        disconnected: &mut Option<watch::Receiver<bool>>,
        download: F,
    ) -> Result<(UpdateJob, T, bool)>
    where
        F: FnOnce(Option<crate::network::DownloadPorts>, bool, Api) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        let (mut job, port, prereleases, api) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            (
                engine.app_updates.begin("客户端更新正在进行，请稍候")?,
                engine.running().then_some(engine.settings.download_ports()),
                engine.settings.update_prereleases,
                engine.api.clone(),
            )
        };
        let download = job
            .download(download(port, prereleases, api), disconnected)
            .await?;
        Ok((job, download, prereleases))
    }

    pub async fn import_shared(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        name: String,
        source: String,
        existing: Option<String>,
        age_key: Option<AgeSecretKey>,
    ) -> Result<()> {
        let expect_current = existing.is_some();
        Self::import_cancellable(
            shared,
            SubscriptionImport {
                name,
                source,
                existing,
                expect_current,
                age_key,
            },
            None,
        )
        .await
        .map(|_| ())
    }

    /// Update an existing remote subscription interactively. When the downloaded
    /// subscription contains proxy group names that conflict with local groups
    /// (cross-subscription load-balance groups or standard extension groups),
    /// returns `SubscriptionUpdateOutcome::Conflict` so the caller can prompt
    /// the user to resolve it directly.
    pub async fn update_profile_interactive(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        name: String,
        source: String,
        id: String,
    ) -> Result<SubscriptionUpdateOutcome> {
        let remote = shared.lock().await.remote.clone();
        if remote.is_some() || !(source.starts_with("https://") || source.starts_with("http://")) {
            Self::import_shared(shared, name, source, Some(id), None).await?;
            return Ok(SubscriptionUpdateOutcome::Updated);
        }
        let url = reqwest::Url::parse(&source).context("订阅 URL 无效")?;
        let (mut job, pending, port) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            let job = engine.subscription_updates.begin("订阅正在更新，请稍候")?;
            engine.require_unprotected_profile(&id)?;
            let profile = engine
                .profiles
                .iter()
                .find(|profile| profile.id == id)
                .context("订阅不存在")?;
            engine.require_current_import(&id, &name, &source)?;
            let pending = peko_client_core::subscription::schedule::PendingUpdate::capture(
                profile.clone(),
                &engine.store,
            )?;
            (
                job,
                pending,
                engine.running().then_some(engine.settings.download_ports()),
            )
        };
        let age_key = pending.profile.age_secret_key.clone();
        let mut disconnected = None;
        let download = job
            .download(
                crate::subscription::download(&url, port, age_key.as_ref()),
                &mut disconnected,
            )
            .await
            .context("订阅更新失败，已保留原配置与运行状态")?;
        let conflicts = {
            let engine = shared.lock().await;
            job.ensure_current(&disconnected)?;
            ensure!(
                pending.is_unchanged(&engine.settings, &engine.profiles, &engine.store)?,
                "订阅在下载期间已改变，已保留现有配置"
            );
            peko_client_core::config::detect_subscription_group_conflicts(
                &download.raw,
                &engine.settings,
                &id,
            )?
        };
        if !conflicts.is_empty() {
            return Ok(SubscriptionUpdateOutcome::Conflict(
                PendingSubscriptionConflict {
                    profile_id: id,
                    profile_name: name,
                    source,
                    conflicts,
                    download,
                    age_secret_key: age_key,
                },
            ));
        }
        let prepared = {
            let engine = shared.lock().await;
            job.ensure_current(&disconnected)?;
            ensure!(
                pending.is_unchanged(&engine.settings, &engine.profiles, &engine.store)?,
                "订阅在下载期间已改变，已保留现有配置"
            );
            engine.prepare_import_validation(Some(&id), &download.raw)?
        };
        let prevalidated = if let Some(prepared) = prepared {
            Some(job.download(prepared.validate(), &mut disconnected).await?)
        } else {
            None
        };
        let mut engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        ensure!(
            pending.is_unchanged(&engine.settings, &engine.profiles, &engine.store)?,
            "订阅在下载期间已改变，已保留现有配置"
        );
        engine
            .import_content_with_prevalidated(
                name,
                source,
                Some(id),
                download,
                age_key,
                prevalidated.as_ref(),
            )
            .await?;
        Ok(SubscriptionUpdateOutcome::Updated)
    }

    /// Commit a previously staged subscription update using the user's chosen
    /// conflict resolution policy.
    pub async fn resolve_subscription_conflict_shared(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        conflict: PendingSubscriptionConflict,
        policy: peko_client_core::config::SubscriptionGroupConflictPolicy,
    ) -> Result<()> {
        let mut engine = shared.lock().await;
        engine.settings.require_mutable()?;
        engine.require_unprotected_profile(&conflict.profile_id)?;
        engine
            .import_content_with_policy(
                conflict.profile_name,
                conflict.source,
                Some(conflict.profile_id),
                conflict.download,
                conflict.age_secret_key,
                None,
                Some(policy),
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn import_cancellable(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        request: SubscriptionImport,
        disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<Option<String>> {
        ensure!(
            !request.expect_current || request.existing.is_some(),
            "订阅不存在"
        );
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let SubscriptionImport {
                name,
                source,
                existing,
                expect_current,
                age_key,
            } = request;
            let command = if let Some(key) = age_key {
                ensure!(existing.is_none(), "请在订阅编辑中更改 age 私钥");
                ControlCommand::ImportWithAge { name, source, key }
            } else {
                ControlCommand::Import {
                    name,
                    source,
                    id: existing,
                    expect_current,
                }
            };
            let imported = remote.request(command).await?;
            let mut engine = shared.lock().await;
            engine.apply_meta(remote.request(ControlCommand::Meta).await?)?;
            return Ok(imported);
        }
        if request.existing.is_none() && request.age_key.is_none() {
            let matched = {
                let engine = shared.lock().await;
                engine.settings.require_mutable()?;
                engine
                    .store
                    .match_approved_import_plugins(&request.source)?
            };
            if matched.len() == 1 {
                let receipt = Self::import_with_plugin_shared(
                    shared,
                    matched[0].manifest.id.clone(),
                    request.name,
                    Some(request.source),
                    std::collections::BTreeMap::new(),
                    disconnected,
                )
                .await?;
                return Ok(Some(receipt.imported));
            }
            if matched.len() > 1 {
                let ids = matched
                    .iter()
                    .map(|item| item.manifest.id.as_str())
                    .collect::<Vec<_>>()
                    .join("、");
                bail!("输入匹配到多个已批准的导入插件（{ids}），请显式指定插件 ID 导入");
            }
        }
        if !(request.source.starts_with("https://") || request.source.starts_with("http://")) {
            return Self::import_local_cancellable(shared, request, disconnected).await;
        }
        diagnostics::track(
            "subscription",
            false,
            Self::import_remote_with(shared, request, disconnected, |url, port, key| async move {
                crate::subscription::download(&url, port, key.as_ref()).await
            }),
        )
        .await
    }

    async fn import_local_cancellable(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        request: SubscriptionImport,
        mut disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<Option<String>> {
        let SubscriptionImport {
            name,
            source,
            existing,
            expect_current,
            age_key,
        } = request;
        ensure!(age_key.is_none(), "age 私钥仅用于远程订阅");
        let (mut job, pending, fallback_to_engine) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            if source.trim().is_empty() {
                bail!("请输入订阅 URL 或本地 YAML 路径");
            }
            let plugin_handled = if let Some(existing_id) = existing.as_deref() {
                engine
                    .store
                    .load_profile_plugin_binding(existing_id)?
                    .is_some()
            } else {
                !engine
                    .store
                    .match_approved_import_plugins(&source)?
                    .is_empty()
            };
            if plugin_handled {
                (None, None, true)
            } else {
                let job = engine.subscription_updates.begin("订阅正在更新，请稍候")?;
                let pending = if let Some(id) = &existing {
                    engine.require_unprotected_profile(id)?;
                    let profile = engine
                        .profiles
                        .iter()
                        .find(|profile| &profile.id == id)
                        .context("订阅不存在")?;
                    if expect_current {
                        engine.require_current_import(id, &name, &source)?;
                    }
                    Some(
                        peko_client_core::subscription::schedule::PendingUpdate::capture(
                            profile.clone(),
                            &engine.store,
                        )?,
                    )
                } else {
                    None
                };
                (Some(job), pending, false)
            }
        };
        if fallback_to_engine {
            if let Some(existing_id) = existing.as_deref() {
                let has_binding = {
                    let engine = shared.lock().await;
                    if expect_current {
                        engine.require_current_import(existing_id, &name, &source)?;
                    }
                    engine
                        .store
                        .load_profile_plugin_binding(existing_id)?
                        .is_some()
                };
                if has_binding {
                    Self::refresh_plugin_profile_shared(
                        shared,
                        existing_id,
                        peko_client_core::import_plugins::PluginEvent::Refresh,
                        disconnected,
                    )
                    .await?;
                    return Ok(None);
                }
            }
            let mut engine = shared.lock().await;
            if expect_current {
                let id = existing.as_deref().context("订阅不存在")?;
                engine.require_current_import(id, &name, &source)?;
            }
            return engine.import(name, source, existing).await.map(|()| None);
        }
        let job = job
            .as_mut()
            .expect("non-plugin local import holds update job");
        let source_path = PathBuf::from(&source);
        let raw = job
            .download(
                async move {
                    tokio::task::spawn_blocking(move || read_profile(&source_path))
                        .await
                        .context("读取本地配置文件失败")?
                },
                &mut disconnected,
            )
            .await?;
        let download = DownloadedSubscription {
            raw,
            usage: None,
            name: None,
        };
        let prepared = {
            let engine = shared.lock().await;
            job.ensure_current(&disconnected)?;
            if let Some(pending) = &pending {
                ensure!(
                    pending.is_unchanged(&engine.settings, &engine.profiles, &engine.store)?,
                    "订阅在导入期间已改变，已保留现有配置"
                );
            }
            engine.prepare_import_validation(existing.as_deref(), &download.raw)?
        };
        let prevalidated = if let Some(prepared) = prepared {
            Some(job.download(prepared.validate(), &mut disconnected).await?)
        } else {
            None
        };
        let mut engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        if let Some(pending) = pending {
            ensure!(
                pending.is_unchanged(&engine.settings, &engine.profiles, &engine.store)?,
                "订阅在导入期间已改变，已保留现有配置"
            );
        }
        engine
            .import_content_with_prevalidated(
                name,
                source,
                existing,
                download,
                None,
                prevalidated.as_ref(),
            )
            .await
    }

    async fn import_remote_with<F, Fut>(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        request: SubscriptionImport,
        mut disconnected: Option<watch::Receiver<bool>>,
        download: F,
    ) -> Result<Option<String>>
    where
        F: FnOnce(reqwest::Url, Option<crate::network::DownloadPorts>, Option<AgeSecretKey>) -> Fut,
        Fut: Future<Output = Result<DownloadedSubscription>>,
    {
        let SubscriptionImport {
            name,
            source,
            existing,
            expect_current,
            age_key,
        } = request;
        let url = reqwest::Url::parse(&source).context("订阅 URL 无效")?;
        let (mut job, pending, port) = {
            let engine = shared.lock().await;
            engine.settings.require_mutable()?;
            let job = engine.subscription_updates.begin("订阅正在更新，请稍候")?;
            let pending = if let Some(id) = &existing {
                engine.require_unprotected_profile(id)?;
                let profile = engine
                    .profiles
                    .iter()
                    .find(|profile| &profile.id == id)
                    .context("订阅不存在")?;
                if expect_current {
                    engine.require_current_import(id, &name, &source)?;
                }
                Some(
                    peko_client_core::subscription::schedule::PendingUpdate::capture(
                        profile.clone(),
                        &engine.store,
                    )?,
                )
            } else {
                None
            };
            (
                job,
                pending,
                engine.running().then_some(engine.settings.download_ports()),
            )
        };
        let age_key = age_key
            .map_or(AgeKeyUpdate::Keep, AgeKeyUpdate::Set)
            .resolve(
                true,
                pending
                    .as_ref()
                    .and_then(|pending| pending.profile.age_secret_key.clone()),
            )?;
        let download = job
            .download(download(url, port, age_key.clone()), &mut disconnected)
            .await
            .context(if existing.is_some() {
                "订阅更新失败，已保留原配置与运行状态"
            } else {
                "订阅下载失败"
            })?;
        // Validate the candidate outside the shared engine lock so slow or
        // unresponsive core validation cannot block unrelated queries or actions.
        let prepared = {
            let engine = shared.lock().await;
            job.ensure_current(&disconnected)?;
            if let Some(pending) = &pending {
                ensure!(
                    pending.is_unchanged(&engine.settings, &engine.profiles, &engine.store)?,
                    "订阅在下载期间已改变，已保留现有配置"
                );
            }
            engine.prepare_import_validation(existing.as_deref(), &download.raw)?
        };
        let prevalidated = if let Some(prepared) = prepared {
            Some(job.download(prepared.validate(), &mut disconnected).await?)
        } else {
            None
        };
        let mut engine = shared.lock().await;
        job.ensure_current(&disconnected)?;
        if let Some(pending) = pending {
            ensure!(
                pending.is_unchanged(&engine.settings, &engine.profiles, &engine.store)?,
                "订阅在下载期间已改变，已保留现有配置"
            );
        }
        diagnostics::stage("apply");
        engine
            .import_content_with_prevalidated(
                name,
                source,
                existing,
                download,
                age_key,
                prevalidated.as_ref(),
            )
            .await
    }

    fn require_current_import(&self, id: &str, name: &str, source: &str) -> Result<()> {
        let profile = self
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .context("订阅不存在")?;
        ensure!(
            profile.name == name && profile.source == source,
            "订阅已修改，请刷新后重试"
        );
        Ok(())
    }

    /// The owner lock covers only preparation and installation, never downloads.
    pub async fn update_geo_shared(shared: &Arc<tokio::sync::Mutex<Self>>) -> Result<()> {
        Self::update_geo_cancellable(shared, None).await
    }

    pub async fn update_geo_source_shared(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        source: assets::GeoSource,
    ) -> Result<()> {
        Self::update_geo_source_cancellable(shared, source, None).await
    }

    pub(crate) async fn update_geo_cancellable(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<()> {
        let (remote, source) = {
            let engine = shared.lock().await;
            (engine.remote.clone(), engine.settings.geo_source)
        };
        if let Some(remote) = remote {
            let _: Value = remote.request(ControlCommand::GeoUpdate).await?;
            let mut engine = shared.lock().await;
            return engine.apply_meta(remote.request(ControlCommand::Meta).await?);
        }
        Self::download_geo_for_with(shared, source, disconnected, |path, port| async move {
            assets::download_geo_for(source, &path, port)
                .await
                .map(|_| ())
        })
        .await
    }

    pub(crate) async fn update_geo_source_cancellable(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        source: assets::GeoSource,
        disconnected: Option<watch::Receiver<bool>>,
    ) -> Result<()> {
        let remote = shared.lock().await.remote.clone();
        if let Some(remote) = remote {
            let _: Value = remote
                .request(ControlCommand::GeoUpdateSource { source })
                .await?;
            let mut engine = shared.lock().await;
            return engine.apply_meta(remote.request(ControlCommand::Meta).await?);
        }
        Self::download_geo_for_with(shared, source, disconnected, |path, port| async move {
            assets::download_geo_for(source, &path, port)
                .await
                .map(|_| ())
        })
        .await
    }

    #[cfg(test)]
    async fn download_geo_with<F, Fut>(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        disconnected: Option<watch::Receiver<bool>>,
        download: F,
    ) -> Result<()>
    where
        F: FnOnce(PathBuf, Option<crate::network::DownloadPorts>) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        Self::download_geo_for_with(shared, assets::GeoSource::MetaCubeX, disconnected, download)
            .await
    }

    pub(crate) async fn download_geo_for_with<F, Fut>(
        shared: &Arc<tokio::sync::Mutex<Self>>,
        source: assets::GeoSource,
        mut disconnected: Option<watch::Receiver<bool>>,
        download: F,
    ) -> Result<()>
    where
        F: FnOnce(PathBuf, Option<crate::network::DownloadPorts>) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        diagnostics::track("geo", false, async {
            let (mut job, staged, port) = {
                let engine = shared.lock().await;
                engine.settings.require_mutable()?;
                let job = engine.geo_updates.begin("Geo 数据正在更新，请稍候")?;
                let staged = tempfile::Builder::new()
                    .prefix(".geo-download-")
                    .tempdir_in(engine.store.runtime())?;
                let port = engine.running().then_some(engine.settings.download_ports());
                append(
                    &engine.logs,
                    "[客户端] 开始下载全部 Geo 数据，下载期间继续使用原数据",
                );
                (job, staged, port)
            };
            job.download(download(staged.path().to_owned(), port), &mut disconnected)
                .await?;
            let mut engine = shared.lock().await;
            job.ensure_current(&disconnected)?;
            diagnostics::stage("install");
            engine
                .install_geo_staged_for(staged.path(), Some(source))
                .await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::test_support::fixture;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn subscription_format_notices_survive_error_context_without_invalidating_views() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            reqwest::Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let count = socket.read(&mut request).await.unwrap();
            assert!(count > 0);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 16\r\n\r\n{\"outbounds\":[]}")
                .await
                .unwrap();
        });
        let error = peko_client_core::subscription::download_routes(
            &url,
            &peko_client_core::network::routes(None, None),
            None,
        )
        .await
        .unwrap_err()
        .context("订阅定时下载失败");
        server.await.unwrap();
        let root = tempfile::tempdir().unwrap();
        let mut owner = fixture(Store::at(root.path().into()).unwrap());
        owner.subscription_error("download", &error);
        let first = owner.subscription_failure.clone().unwrap();
        assert!(first.message.contains("Mihomo/Clash Meta YAML"));
        assert!(first.message.contains("保留原配置与运行状态"));
        assert_eq!(owner.view_revision(), 0);

        owner.subscription_failure = None;
        owner.subscription_error("download", &error);
        assert_ne!(
            owner.subscription_failure.as_ref().unwrap().revision,
            first.revision
        );
        let failure = owner.subscription_failure.clone();
        owner.subscription_error("download", &anyhow::anyhow!("连接超时"));
        assert_ne!(owner.subscription_failure, failure);
        assert!(
            owner
                .subscription_failure
                .as_ref()
                .unwrap()
                .message
                .contains("连接超时")
        );
        assert_eq!(owner.view_revision(), 0);
    }

    #[tokio::test]
    async fn protection_rejects_every_download_before_network_io() {
        use crate::claude_check::protection::{Previous, Protection};
        let root = tempfile::tempdir().unwrap();
        let mut owner = fixture(Store::at(root.path().into()).unwrap());
        owner.settings.claude_protection = Some(Arc::new(Protection::new(
            "fixture".into(),
            "node".into(),
            Previous {
                mode: "rule".into(),
                proxy_mode: ProxyMode::Off,
                selectors: Default::default(),
            },
        )));
        let shared = Arc::new(tokio::sync::Mutex::new(owner));
        let subscription = Engine::import_remote_with(
            &shared,
            SubscriptionImport {
                name: "Fixture".into(),
                source: "https://example.test/sub".into(),
                existing: None,
                expect_current: false,
                age_key: None,
            },
            None,
            |_, _, _| async {
                anyhow::bail!("protected subscription download reached the network")
            },
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert!(subscription.to_string().contains("Claude 保护"));
        let app =
            Engine::download_app_update_with::<(), _, _>(&shared, &mut None, |_, _, _| async {
                anyhow::bail!("protected app update reached the network")
            })
            .await
            .unwrap_err();
        assert!(app.to_string().contains("Claude 保护"));
        let geo = Engine::download_geo_with(&shared, None, |_, _| async {
            anyhow::bail!("protected Geo download reached the network")
        })
        .await
        .map(|_| ())
        .unwrap_err();
        assert!(geo.to_string().contains("Claude 保护"));
    }

    #[tokio::test]
    async fn stopped_owner_does_not_probe_or_change_network_settings() {
        let root = tempfile::tempdir().unwrap();
        let mut owner = fixture(Store::at(root.path().to_owned()).unwrap());
        owner.settings.proxy_mode = ProxyMode::Tun;
        let settings = serde_json::to_value(&owner.settings).unwrap();
        let shared = Arc::new(tokio::sync::Mutex::new(owner));
        assert!(
            Engine::recover_unreachable_shared(&shared)
                .await
                .unwrap()
                .is_none()
        );
        let owner = shared.lock().await;
        assert_eq!(serde_json::to_value(&owner.settings).unwrap(), settings);
        assert_eq!(owner.view_revision(), 0);
        assert!(owner.logs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn changing_views_cancels_a_pending_unreachable_recovery() {
        let root = tempfile::tempdir().unwrap();
        let mut owner = fixture(Store::at(root.path().to_owned()).unwrap());
        let mut job = owner.unreachable_recovery.begin("busy").unwrap();
        owner.invalidate_views();
        assert!(job.ensure_current(&None).is_err());
        assert!(
            job.download(std::future::pending::<Result<bool>>(), &mut None)
                .await
                .is_err()
        );
        drop(job);
        assert!(owner.unreachable_recovery.begin("busy").is_ok());
    }

    #[tokio::test]
    async fn slow_download_does_not_lock_owner_and_stop_cancels_it() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let shared = Arc::new(tokio::sync::Mutex::new(fixture(store.clone())));
        let (started, ready) = oneshot::channel();
        let running = shared.clone();
        let task = tokio::spawn(async move {
            Engine::download_geo_with(&running, None, |path, _| async move {
                std::fs::write(path.join("partial"), b"incomplete")?;
                started.send(()).unwrap();
                std::future::pending::<Result<()>>().await
            })
            .await
        });
        ready.await.unwrap();
        {
            let owner = shared.try_lock().expect("download held the owner lock");
            assert_eq!(owner.geo_manifest.version, "fixture");
            assert!(owner.geo_updates.begin("busy").is_err());
            owner.geo_updates.cancel();
        }
        let error = task.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("已取消"));
        assert!(
            std::fs::read_dir(store.runtime()).unwrap().next().is_none(),
            "cancelled temporary data must be removed"
        );
        assert!(shared.lock().await.geo_updates.begin("busy").is_ok());
    }

    #[tokio::test]
    async fn disconnected_client_cancels_download_before_installation() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let shared = Arc::new(tokio::sync::Mutex::new(fixture(store.clone())));
        let (cancel, disconnected) = watch::channel(false);
        let (started, ready) = oneshot::channel();
        let running = shared.clone();
        let task = tokio::spawn(async move {
            Engine::download_geo_with(&running, Some(disconnected), |path, _| async move {
                std::fs::write(path.join("partial"), b"incomplete")?;
                started.send(()).unwrap();
                std::future::pending::<Result<()>>().await
            })
            .await
        });
        ready.await.unwrap();
        cancel.send_replace(true);
        assert!(
            task.await
                .unwrap()
                .unwrap_err()
                .to_string()
                .contains("断开")
        );
        assert!(std::fs::read_dir(store.runtime()).unwrap().next().is_none());
        assert!(shared.lock().await.geo_updates.begin("busy").is_ok());
    }

    #[tokio::test]
    async fn slow_client_update_does_not_block_owner_and_can_be_cancelled() {
        let root = tempfile::tempdir().unwrap();
        let shared = Arc::new(tokio::sync::Mutex::new(fixture(
            Store::at(root.path().to_owned()).unwrap(),
        )));
        let (started, ready) = oneshot::channel();
        let running = shared.clone();
        let task = tokio::spawn(async move {
            Engine::download_app_update_with(&running, &mut None, |_, _, _| async move {
                started.send(()).unwrap();
                std::future::pending::<Result<()>>().await
            })
            .await
        });
        ready.await.unwrap();
        {
            let owner = shared.try_lock().expect("download held the owner lock");
            assert!(owner.app_updates.begin("busy").is_err());
            owner.app_updates.cancel();
        }
        assert!(task.await.unwrap().is_err());
        assert!(shared.lock().await.app_updates.begin("busy").is_ok());
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn update_preparation_releases_owner_and_rechecks_changes_before_commit() {
        use std::sync::atomic::{AtomicBool, Ordering};

        for scenario in 0..6 {
            let root = tempfile::tempdir().unwrap();
            let shared = Arc::new(tokio::sync::Mutex::new(fixture(
                Store::at(root.path().to_owned()).unwrap(),
            )));
            let job = shared.lock().await.app_updates.begin("busy").unwrap();
            let prereleases = shared.lock().await.settings.update_prereleases;
            let (disconnected_tx, disconnected) = watch::channel(false);
            let (started, ready) = oneshot::channel();
            let (finish, resume) = oneshot::channel();
            let cancelled = Arc::new(AtomicBool::new(false));
            let observed = cancelled.clone();
            let running = shared.clone();
            let mut gui_lock = None;
            let task = tokio::spawn(async move {
                crate::control::prepare_update_handoff(
                    &running,
                    &job,
                    &Some(disconnected),
                    prereleases,
                    move |_, _, _| async move {
                        started.send(()).unwrap();
                        resume.await.unwrap();
                        Ok(())
                    },
                    move |_: &()| {
                        observed.store(true, Ordering::SeqCst);
                        Ok(())
                    },
                )
                .await
                .map(|_| ())
            });
            ready.await.unwrap();
            {
                let mut owner = shared.try_lock().expect("preparation held the owner lock");
                match scenario {
                    1 => owner.app_updates.cancel(),
                    2 => owner.settings.update_prereleases = !prereleases,
                    3 => {
                        disconnected_tx.send_replace(true);
                    }
                    4 => {
                        let lock = std::fs::File::options()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(false)
                            .open(owner.store.root.join("gui-session.lock"))
                            .unwrap();
                        lock.try_lock().unwrap();
                        std::fs::write(
                            owner.store.root.join("gui-session.json"),
                            serde_json::to_vec(&serde_json::json!({
                                "pid": std::process::id(),
                                "nonce": "00000000-0000-0000-0000-000000000000"
                            }))
                            .unwrap(),
                        )
                        .unwrap();
                        gui_lock = Some(lock);
                    }
                    5 => {
                        use crate::claude_check::protection::{Previous, Protection};
                        owner.settings.claude_protection = Some(Arc::new(Protection::new(
                            "fixture".into(),
                            "node".into(),
                            Previous {
                                mode: "rule".into(),
                                proxy_mode: ProxyMode::Off,
                                selectors: Default::default(),
                            },
                        )));
                    }
                    _ => {}
                }
            }
            finish.send(()).unwrap();
            let result = task.await.unwrap();
            assert_eq!(result.is_ok(), scenario == 0);
            assert_eq!(cancelled.load(Ordering::SeqCst), scenario != 0);
            drop(gui_lock);
        }
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[tokio::test]
    async fn deferred_update_handoff_surfaces_cancel_write_failures() {
        let root = tempfile::tempdir().unwrap();
        let shared = Arc::new(tokio::sync::Mutex::new(fixture(
            Store::at(root.path().to_owned()).unwrap(),
        )));
        let job = shared.lock().await.app_updates.begin("busy").unwrap();
        let prereleases = shared.lock().await.settings.update_prereleases;
        let (disconnected_tx, disconnected) = watch::channel(false);
        let error = crate::control::prepare_update_handoff(
            &shared,
            &job,
            &Some(disconnected),
            prereleases,
            move |_, _, _| async move {
                disconnected_tx.send_replace(true);
                Ok(())
            },
            |_| Err(anyhow::anyhow!("cancel marker disk full")),
        )
        .await
        .map(|_| ())
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("取消更新交接失败"), "{message}");
        assert!(message.contains("cancel marker disk full"), "{message}");
    }

    #[tokio::test]
    async fn explicit_import_can_change_source_but_stale_update_cannot() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let profile = Profile {
            age_secret_key: None,
            builtin: false,
            id: uuid::Uuid::new_v4().to_string(),
            name: "Fixture".into(),
            source: "https://example.test/current".into(),
            updated: 1,
            usage: None,
        };
        let path = store.profile_path(&profile.id).unwrap();
        let original = "proxies: []\nrules: ['MATCH,DIRECT']\n";
        atomic_write(&path, original.as_bytes()).unwrap();
        let mut owner = fixture(store);
        owner.profiles.push(profile.clone());
        let shared = Arc::new(tokio::sync::Mutex::new(owner));
        let called = Arc::new(AtomicBool::new(false));

        for expect_current in [true, false] {
            let attempt_called = called.clone();
            let error = Engine::import_remote_with(
                &shared,
                SubscriptionImport {
                    name: profile.name.clone(),
                    source: "https://example.test/replacement".into(),
                    existing: Some(profile.id.clone()),
                    expect_current,
                    age_key: None,
                },
                None,
                move |_, _, _| async move {
                    attempt_called.store(true, Ordering::SeqCst);
                    bail!("HTTP 503")
                },
            )
            .await
            .unwrap_err();
            if expect_current {
                assert!(error.to_string().contains("订阅已修改"));
                assert!(!called.load(Ordering::SeqCst));
            } else {
                assert!(format!("{error:#}").contains("已保留原配置与运行状态"));
                assert!(called.load(Ordering::SeqCst));
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        }
    }

    #[tokio::test]
    async fn manual_subscription_download_preserves_an_edited_profile() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let profile = Profile {
            age_secret_key: None,
            builtin: false,
            id: uuid::Uuid::new_v4().to_string(),
            name: "Fixture".into(),
            source: "https://example.test/sub".into(),
            updated: 1,
            usage: None,
        };
        let path = store.profile_path(&profile.id).unwrap();
        let original = "proxies: []\nrules: ['MATCH,DIRECT']\n";
        atomic_write(&path, original.as_bytes()).unwrap();
        let mut owner = fixture(store);
        owner.profiles.push(profile.clone());
        owner.settings.subscription_update_interval_minutes = 0;
        let shared = Arc::new(tokio::sync::Mutex::new(owner));
        let (started, ready) = oneshot::channel();
        let (finish, resume) = oneshot::channel();
        let running = shared.clone();
        let task = tokio::spawn(async move {
            Engine::import_remote_with(
                &running,
                SubscriptionImport {
                    name: profile.name,
                    source: profile.source,
                    existing: Some(profile.id),
                    expect_current: true,
                    age_key: None,
                },
                None,
                |_, _, _| async move {
                    started.send(()).unwrap();
                    resume.await.unwrap();
                    Ok(DownloadedSubscription {
                        raw: "proxies: []\nrules: ['MATCH,REJECT']\n".into(),
                        usage: None,
                        name: None,
                    })
                },
            )
            .await
        });
        ready.await.unwrap();
        {
            let mut owner = shared.try_lock().expect("download held the owner lock");
            owner.profiles[0].source = "https://example.test/edited".into();
        }
        finish.send(()).unwrap();
        assert!(
            task.await
                .unwrap()
                .unwrap_err()
                .to_string()
                .contains("已改变")
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), original);
    }

    #[tokio::test]
    async fn scheduled_and_manual_subscription_updates_share_a_cancellable_gate() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let profile = Profile {
            age_secret_key: None,
            builtin: false,
            id: uuid::Uuid::new_v4().to_string(),
            name: "Fixture".into(),
            source: "https://example.test/sub".into(),
            updated: 100,
            usage: None,
        };
        atomic_write(
            &store.profile_path(&profile.id).unwrap(),
            b"proxies: []\nrules: ['MATCH,DIRECT']\n",
        )
        .unwrap();
        let mut owner = fixture(store);
        owner.settings.subscription_update_interval_minutes = 1;
        owner.profiles.push(profile.clone());
        let shared = Arc::new(tokio::sync::Mutex::new(owner));
        let (started, ready) = oneshot::channel();
        let running = shared.clone();
        let manual_profile = profile.clone();
        let manual = tokio::spawn(async move {
            Engine::import_remote_with(
                &running,
                SubscriptionImport {
                    name: manual_profile.name,
                    source: manual_profile.source,
                    existing: Some(manual_profile.id),
                    expect_current: true,
                    age_key: None,
                },
                None,
                |_, _, _| async move {
                    started.send(()).unwrap();
                    std::future::pending().await
                },
            )
            .await
        });
        ready.await.unwrap();
        let mut schedule = peko_client_core::subscription::schedule::Schedule::default();
        {
            let owner = shared.lock().await;
            assert!(
                owner
                    .prepare_scheduled_subscription(&mut schedule, 160)
                    .unwrap()
                    .is_none()
            );
            owner.subscription_updates.cancel();
        }
        assert!(manual.await.unwrap().is_err());
        let (mut job, pending, _) = shared
            .lock()
            .await
            .prepare_scheduled_subscription(&mut schedule, 160)
            .unwrap()
            .expect("a busy manual update must not consume the scheduled attempt");
        assert_eq!(pending.profile.id, profile.id);
        let (started, ready) = oneshot::channel();
        let scheduled = tokio::spawn(async move {
            job.download(
                async {
                    started.send(()).unwrap();
                    std::future::pending::<Result<()>>().await
                },
                &mut None,
            )
            .await
        });
        ready.await.unwrap();
        let error = Engine::import_remote_with(
            &shared,
            SubscriptionImport {
                name: profile.name,
                source: profile.source,
                existing: Some(profile.id),
                expect_current: true,
                age_key: None,
            },
            None,
            |_, _, _| async move { bail!("scheduled gate did not stop manual download") },
        )
        .await
        .map(|_| ())
        .unwrap_err();
        assert!(format!("{error:#}").contains("订阅正在更新"));
        shared.lock().await.subscription_updates.cancel();
        assert!(scheduled.await.unwrap().is_err());
        assert!(
            shared
                .lock()
                .await
                .subscription_updates
                .begin("busy")
                .is_ok()
        );
    }

    #[tokio::test]
    async fn import_validation_runs_outside_engine_lock_and_reuses_result() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let mut owner = fixture(store);
        let calls = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        let calls_hook = calls.clone();
        owner.test_desktop = Some(crate::engine::test_support::DesktopController {
            qualified: true,
            running: Some(false),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: Some(Arc::new(move |_| {
                calls_hook.fetch_add(1, Ordering::SeqCst);
                let _ = started_tx.send(());
                let _ = release_rx.lock().unwrap().recv();
                Ok(())
            })),
        });
        let shared = Arc::new(tokio::sync::Mutex::new(owner));
        let running = shared.clone();
        let import_task = tokio::spawn(async move {
            Engine::import_remote_with(
                &running,
                SubscriptionImport {
                    name: "New Sub".into(),
                    source: "https://example.test/new-sub".into(),
                    existing: None,
                    expect_current: false,
                    age_key: None,
                },
                None,
                |_, _, _| async {
                    Ok(DownloadedSubscription {
                        raw: "proxies: []\nrules: ['MATCH,DIRECT']\n".into(),
                        usage: None,
                        name: None,
                    })
                },
            )
            .await
        });

        tokio::task::spawn_blocking(move || started_rx.recv_timeout(Duration::from_secs(3)))
            .await
            .unwrap()
            .expect("validation should start");
        {
            let owner = shared
                .try_lock()
                .expect("validation must not hold the shared engine lock");
            assert!(owner.profiles.is_empty());
        }
        release_tx.send(()).unwrap();
        import_task.await.unwrap().unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "prevalidated import must not re-run validation inside the commit lock"
        );
        let owner = shared.lock().await;
        assert_eq!(owner.profiles.len(), 1);
        assert_eq!(owner.profiles[0].name, "New Sub");
    }

    #[tokio::test]
    async fn local_import_validation_runs_outside_engine_lock() {
        let root = tempfile::tempdir().unwrap();
        let source_file = root.path().join("local.yaml");
        std::fs::write(&source_file, "proxies: []\nrules: ['MATCH,DIRECT']\n").unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let mut owner = fixture(store);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
        owner.test_desktop = Some(crate::engine::test_support::DesktopController {
            qualified: true,
            running: Some(false),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: Some(Arc::new(move |_| {
                let _ = started_tx.send(());
                let _ = release_rx.lock().unwrap().recv();
                Ok(())
            })),
        });
        let shared = Arc::new(tokio::sync::Mutex::new(owner));
        let running = shared.clone();
        let path_str = source_file.to_string_lossy().into_owned();
        let import_task = tokio::spawn(async move {
            Engine::import_cancellable(
                &running,
                SubscriptionImport {
                    name: "Local Sub".into(),
                    source: path_str,
                    existing: None,
                    expect_current: false,
                    age_key: None,
                },
                None,
            )
            .await
        });

        tokio::task::spawn_blocking(move || started_rx.recv_timeout(Duration::from_secs(3)))
            .await
            .unwrap()
            .expect("local validation should start");
        {
            let owner = shared
                .try_lock()
                .expect("local import validation must not hold the shared engine lock");
            assert!(owner.profiles.is_empty());
        }
        release_tx.send(()).unwrap();
        import_task.await.unwrap().unwrap();
        let owner = shared.lock().await;
        assert_eq!(owner.profiles.len(), 1);
        assert_eq!(owner.profiles[0].name, "Local Sub");
    }

    #[tokio::test]
    async fn download_geo_for_switches_geo_source_and_rolls_back_on_validation_error() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::at(root.path().to_owned()).unwrap();
        let mut owner = fixture(store.clone());
        owner.test_desktop = Some(crate::engine::test_support::DesktopController {
            qualified: true,
            running: Some(false),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |payload| {
                ensure!(
                    payload.contains("GEOSITE,ai,DIRECT"),
                    "missing DustinWinAll probe rule"
                );
                Ok(())
            },
            validate_hook: None,
        });
        let shared = Arc::new(tokio::sync::Mutex::new(owner));

        let build_staged = |path: &std::path::Path, source: assets::GeoSource| {
            let mut files = Vec::new();
            for name in assets::GEO_FILES {
                let content = format!("{name}-{}", source.as_str());
                std::fs::write(path.join(name), content.as_bytes()).unwrap();
                let (sha256, size) = assets::hash_file(&path.join(name)).unwrap();
                files.push(assets::GeoFile {
                    name: name.into(),
                    source: format!("https://github.com/example/{name}"),
                    sha256,
                    size,
                });
            }
            let manifest = assets::GeoManifest {
                version: "2026-12-10T00:00:00Z".into(),
                updated: 1,
                installed_at: None,
                source,
                files,
            };
            std::fs::write(
                path.join(assets::MANIFEST),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        };

        Engine::download_geo_for_with(
            &shared,
            assets::GeoSource::DustinWinAll,
            None,
            |path, _| async move {
                build_staged(&path, assets::GeoSource::DustinWinAll);
                Ok(())
            },
        )
        .await
        .unwrap();

        {
            let owner = shared.lock().await;
            assert_eq!(owner.settings.geo_source, assets::GeoSource::DustinWinAll);
            assert_eq!(owner.geo_manifest.source, assets::GeoSource::DustinWinAll);
            assert_eq!(
                store.read_settings().unwrap().geo_source,
                assets::GeoSource::DustinWinAll
            );
        }

        // Validation rejection leaves previous GeoSource and manifest intact.
        {
            let mut owner = shared.lock().await;
            owner.test_desktop.as_mut().unwrap().validate = |_| bail!("invalid geo probe");
        }
        let err = Engine::download_geo_for_with(
            &shared,
            assets::GeoSource::DustinWinLite,
            None,
            |path, _| async move {
                build_staged(&path, assets::GeoSource::DustinWinLite);
                Ok(())
            },
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("invalid geo probe"), "{err:#}");
        let owner = shared.lock().await;
        assert_eq!(owner.settings.geo_source, assets::GeoSource::DustinWinAll);
        assert_eq!(owner.geo_manifest.source, assets::GeoSource::DustinWinAll);
    }

    #[tokio::test]
    async fn https_url_prefix_auto_matches_import_plugin_through_import_cancellable() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("data")).unwrap();
        std::fs::create_dir_all(store.root.join("profiles")).unwrap();
        let mut engine = fixture(store);
        engine.test_desktop = Some(crate::engine::test_support::DesktopController {
            qualified: true,
            running: Some(false),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: None,
        });

        let src = dir.path().join("prefix-plugin");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("manifest.json"),
            serde_json::to_vec(&serde_json::json!({
                "api_version": 2,
                "id": "example.https-prefix",
                "name": "Prefix Plugin",
                "version": "1.0.0",
                "match": { "url_prefixes": ["https://portal.example.invalid/install?"] }
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            src.join("entry.js"),
            r#"
function resolve(ctx) {
  return {
    action: "result",
    yaml: "proxies:\n  - {name: prefix-node, type: socks5, server: 1.1.1.1, port: 1080}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [prefix-node]}\nrules:\n  - MATCH,Proxy\n",
    name: "Matched From Prefix"
  };
}
"#,
        )
        .unwrap();
        engine.store.install_import_plugin(&src).unwrap();
        engine
            .store
            .approve_import_plugin("example.https-prefix")
            .unwrap();
        let shared = Arc::new(tokio::sync::Mutex::new(engine));

        let imported = Engine::import_cancellable(
            &shared,
            SubscriptionImport {
                name: String::new(),
                source: "https://portal.example.invalid/install?token=abc".into(),
                existing: None,
                expect_current: false,
                age_key: None,
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(imported.as_deref(), Some("Matched From Prefix"));
        let owner = shared.lock().await;
        let profile = owner
            .profiles
            .iter()
            .find(|p| p.source == "plugin://example.https-prefix")
            .unwrap();
        assert!(profile.is_plugin());
        assert!(!profile.is_local());
    }

    #[tokio::test]
    async fn new_import_with_traffic_stats_enabled_validates_only_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("data")).unwrap();
        std::fs::create_dir_all(store.root.join("profiles")).unwrap();
        let mut engine = fixture(store);
        engine.settings.traffic_stats_enabled = true;
        let validation_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_hook = Arc::clone(&validation_count);
        engine.test_desktop = Some(crate::engine::test_support::DesktopController {
            qualified: true,
            running: Some(false),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: Some(Arc::new(move |_| {
                count_hook.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })),
        });
        let shared = Arc::new(tokio::sync::Mutex::new(engine));

        let imported = Engine::import_remote_with(
            &shared,
            SubscriptionImport {
                name: "Traffic Stats Sub".into(),
                source: "https://example.invalid/sub.yaml".into(),
                existing: None,
                expect_current: false,
                age_key: None,
            },
            None,
            |_, _, _| async {
                Ok(DownloadedSubscription {
                    raw: "proxies:\n  - {name: node1, type: socks5, server: 1.1.1.1, port: 1080}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [node1]}\nrules:\n  - MATCH,Proxy\n".into(),
                    usage: None,
                    name: None,
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(imported, None);
        assert_eq!(
            validation_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "new subscription import must reuse its pre-generated ID and prevalidated payload instead of validating twice"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn active_running_subscription_update_validates_outside_engine_lock() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    loop {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        req.extend_from_slice(&buf[..n]);
                        if let Some(headers_end) =
                            req.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            let headers_end = headers_end + 4;
                            let headers = String::from_utf8_lossy(&req[..headers_end]);
                            let content_len = headers
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            while req.len() < headers_end + content_len {
                                let m = sock.read(&mut buf).await.unwrap_or(0);
                                if m == 0 {
                                    break;
                                }
                                req.extend_from_slice(&buf[..m]);
                            }
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&req);
                    let first_line = head.lines().next().unwrap_or("");
                    let (status, body) = if first_line.starts_with("GET /configs ") {
                        ("200 OK", r#"{"mode":"rule","tun":{"enable":false}}"#)
                    } else if first_line.starts_with("GET /version ") {
                        ("200 OK", r#"{"version":"fixture"}"#)
                    } else if first_line.starts_with("GET /proxies ") {
                        ("200 OK", r#"{"proxies":{}}"#)
                    } else {
                        ("204 No Content", "")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("data")).unwrap();
        std::fs::create_dir_all(store.root.join("profiles")).unwrap();
        std::fs::create_dir_all(store.runtime()).unwrap();
        let initial_yaml = "proxies:\n  - {name: old-node, type: socks5, server: 1.1.1.1, port: 1080}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [old-node]}\nrules:\n  - MATCH,Proxy\n";
        let updated_yaml = "proxies:\n  - {name: new-node, type: socks5, server: 1.1.1.1, port: 1081}\nproxy-groups:\n  - {name: Proxy, type: select, proxies: [new-node]}\nrules:\n  - MATCH,Proxy\n";
        let profile = Profile {
            id: uuid::Uuid::new_v4().to_string(),
            name: "Active Sub".into(),
            source: "https://example.invalid/sub.yaml".into(),
            updated: 1,
            usage: None,
            builtin: false,
            age_secret_key: None,
        };
        let profile_path = store.profile_path(&profile.id).unwrap();
        atomic_write(&profile_path, initial_yaml.as_bytes()).unwrap();
        atomic_write(
            &store.runtime().join("config.yaml"),
            initial_yaml.as_bytes(),
        )
        .unwrap();

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let gate = Arc::new(std::sync::Mutex::new((entered_tx, release_rx)));
        let validation_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_hook = Arc::clone(&validation_count);

        let mut engine = test_support::fixture_with_validator(store.clone());
        engine.settings.controller_port = port;
        engine.settings.active_profile = Some(profile.id.clone());
        engine.api = Api::new(&engine.settings).unwrap();
        engine.profiles.push(profile.clone());
        store.save_settings(&engine.settings).unwrap();
        engine.test_desktop = Some(crate::engine::test_support::DesktopController {
            qualified: true,
            running: Some(true),
            #[cfg(target_os = "linux")]
            start: None,
            system_proxy: Default::default(),
            validate: |_| Ok(()),
            validate_hook: Some(Arc::new(move |_| {
                count_hook.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (entered_tx, release_rx) = &*gate.lock().unwrap();
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
                Ok(())
            })),
        });
        let shared = Arc::new(tokio::sync::Mutex::new(engine));
        let shared_for_task = Arc::clone(&shared);
        let existing_id = profile.id.clone();
        let mut task = tokio::spawn(async move {
            Engine::import_remote_with(
                &shared_for_task,
                SubscriptionImport {
                    name: "Active Sub".into(),
                    source: "https://example.invalid/sub.yaml".into(),
                    existing: Some(existing_id),
                    expect_current: true,
                    age_key: None,
                },
                None,
                move |_, _, _| async move {
                    Ok(DownloadedSubscription {
                        raw: updated_yaml.into(),
                        usage: None,
                        name: None,
                    })
                },
            )
            .await
        });

        let wait_entered = tokio::task::spawn_blocking(move || entered_rx.recv());
        tokio::pin!(wait_entered);
        tokio::select! {
            res = &mut wait_entered => {
                res.unwrap().unwrap();
            }
            outcome = &mut task => {
                panic!("active subscription update finished before validation gate: {outcome:?}");
            }
        }
        assert!(
            shared.try_lock().is_ok(),
            "shared Engine mutex must stay unlocked while active profile validation runs"
        );
        release_tx.send(()).unwrap();
        let result = task.await.unwrap().unwrap();
        assert_eq!(result, None);
        assert_eq!(
            validation_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "active running subscription update must reuse its prevalidated live config instead of re-validating inside the lock"
        );
        assert!(
            std::fs::read_to_string(store.runtime().join("config.yaml"))
                .unwrap()
                .contains("new-node")
        );
        server.abort();
    }
}
