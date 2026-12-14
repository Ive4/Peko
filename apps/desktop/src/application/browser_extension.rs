use super::*;
use peko::platform::browser_host;
use std::time::Duration;

pub(super) struct State {
    pub loaded: bool,
    pub busy: bool,
    pub installed: bool,
    pub guide_open: bool,
    pub repo_url: String,
    pub feedback: String,
    pub feedback_error: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            loaded: false,
            busy: false,
            installed: false,
            guide_open: false,
            repo_url: browser_host::EXTENSION_REPO_URL.to_owned(),
            feedback: String::new(),
            feedback_error: false,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum Reply {
    Status(Result<browser_host::HostStatus, String>),
    Prepared(Result<browser_host::SetupOutcome, String>),
    Uninstalled(Result<browser_host::UninstallReport, String>),
}

#[cfg(test)]
impl Reply {
    pub(super) fn prepared_fixture(outcome: browser_host::SetupOutcome) -> Self {
        Self::Prepared(Ok(outcome))
    }
}

async fn resolve_store(engine: Option<Arc<Mutex<Engine>>>) -> Result<Store, String> {
    if let Some(engine) = engine
        && let Ok(guard) = tokio::time::timeout(Duration::from_secs(3), engine.lock()).await
    {
        return Ok(Store {
            root: guard.store.root.clone(),
        });
    }
    tokio::task::spawn_blocking(|| startup_store().map_err(|error| format!("{error:#}")))
        .await
        .map_err(|error| error.to_string())?
}

impl App {
    pub(super) fn refresh_browser_extension_status(&mut self) -> Task<Message> {
        if self.exiting || self.browser_extension.busy {
            return Task::none();
        }
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                tokio::task::spawn_blocking(move || {
                    browser_host::status(&store).map_err(|e| format!("{e:#}"))
                })
                .await
                .map_err(|error| error.to_string())?
            },
            |result| Message::BrowserExtensionDone(Box::new(Reply::Status(result))),
        )
    }

    pub(super) fn install_browser_extension(&mut self) -> Task<Message> {
        if self.exiting
            || self.browser_extension.busy
            || self.settings.claude_protection.is_some()
            || self.claude.protection_pending.is_some()
        {
            return Task::none();
        }
        self.browser_extension.busy = true;
        self.browser_extension.guide_open = true;
        self.browser_extension.feedback.clear();
        self.browser_extension.feedback_error = false;
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                tokio::task::spawn_blocking(move || {
                    browser_host::prepare_and_open_extension(&store).map_err(|e| format!("{e:#}"))
                })
                .await
                .map_err(|error| error.to_string())?
            },
            |result| Message::BrowserExtensionDone(Box::new(Reply::Prepared(result))),
        )
    }

    pub(super) fn uninstall_browser_extension(&mut self) -> Task<Message> {
        if self.exiting
            || self.browser_extension.busy
            || self.settings.claude_protection.is_some()
            || self.claude.protection_pending.is_some()
        {
            return Task::none();
        }
        self.browser_extension.busy = true;
        self.browser_extension.feedback.clear();
        self.browser_extension.feedback_error = false;
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                tokio::task::spawn_blocking(move || {
                    browser_host::uninstall(&store).map_err(|e| format!("{e:#}"))
                })
                .await
                .map_err(|error| error.to_string())?
            },
            |result| Message::BrowserExtensionDone(Box::new(Reply::Uninstalled(result))),
        )
    }

    pub(super) fn open_browser_extension_repo(&mut self) -> Task<Message> {
        if self.exiting {
            return Task::none();
        }
        let failure = self.presentation_language.text(
            "无法打开扩展仓库页面",
            "Could not open the extension repository",
        );
        let url = browser_host::EXTENSION_REPO_URL.to_owned();
        Task::perform(
            async move {
                match tokio::task::spawn_blocking(move || platform::open_url(&url)).await {
                    Ok(result) => result.map_err(|error| error.to_string()),
                    Err(error) => Err(error.to_string()),
                }
            },
            move |result| Message::ExternalPageOpened(failure, result),
        )
    }

    pub(super) fn finish_browser_extension(&mut self, reply: Reply) -> Task<Message> {
        match reply {
            Reply::Status(result) => {
                if let Ok(status) = result {
                    self.browser_extension.loaded = true;
                    self.browser_extension.installed =
                        status.manifest_exists && !status.registered_targets.is_empty();
                    if self.browser_extension.repo_url.is_empty() {
                        self.browser_extension.repo_url =
                            browser_host::EXTENSION_REPO_URL.to_owned();
                    }
                }
            }
            Reply::Prepared(result) => {
                self.browser_extension.busy = false;
                match result {
                    Ok(outcome) => {
                        self.browser_extension.loaded = true;
                        self.browser_extension.installed = true;
                        self.browser_extension.guide_open = true;
                        self.browser_extension.repo_url =
                            browser_host::EXTENSION_REPO_URL.to_owned();
                        self.browser_extension.feedback_error = false;
                        let message = if let Some(opened) = outcome.opened_browser {
                            match self.presentation_language {
                                Language::SimplifiedChinese => format!(
                                    "已在 {} 打开扩展管理页（{}），本地桥接已就绪；若尚未安装扩展，请先从下方仓库下载并加载。",
                                    opened.browser_name, opened.extensions_url
                                ),
                                Language::English => format!(
                                    "Opened {} ({}) with native bridge ready. If the extension is not installed yet, download and load it from the repository below.",
                                    opened.browser_name, opened.extensions_url
                                ),
                            }
                        } else {
                            let reason = outcome.browser_error.as_deref().unwrap_or("");
                            match self.presentation_language {
                                Language::SimplifiedChinese => format!(
                                    "本地桥接已就绪；请手动打开 chrome://extensions/ 并加载从下方仓库下载的扩展{}",
                                    if reason.is_empty() {
                                        String::new()
                                    } else {
                                        format!("（{reason}）")
                                    }
                                ),
                                Language::English => format!(
                                    "Native bridge ready; open chrome://extensions/ manually and load the extension downloaded from the repository below{}",
                                    if reason.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" ({reason})")
                                    }
                                ),
                            }
                        };
                        self.browser_extension.feedback = message.clone();
                        self.show_notice(message, false);
                    }
                    Err(error) => {
                        self.browser_extension.feedback_error = true;
                        self.browser_extension.feedback = error.clone();
                        self.show_notice(error, true);
                    }
                }
            }
            Reply::Uninstalled(result) => {
                self.browser_extension.busy = false;
                match result {
                    Ok(_) => {
                        self.browser_extension.loaded = true;
                        self.browser_extension.installed = false;
                        self.browser_extension.feedback_error = false;
                        let message = self
                            .presentation_language
                            .text(
                                "已卸载浏览器扩展本地桥接（若不再需要，可在浏览器扩展页移除扩展）",
                                "Browser extension native bridge uninstalled.",
                            )
                            .to_owned();
                        self.browser_extension.feedback = message.clone();
                        self.show_notice(message, false);
                    }
                    Err(error) => {
                        self.browser_extension.feedback_error = true;
                        self.browser_extension.feedback = error.clone();
                        self.show_notice(error, true);
                    }
                }
            }
        }
        Task::none()
    }
}
