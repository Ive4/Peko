use super::*;
use peko::platform::browser_host;
use std::time::Duration;

#[derive(Default)]
pub(super) struct State {
    pub loaded: bool,
    pub busy: bool,
    pub installed: bool,
    pub guide_open: bool,
    pub extension_dir: String,
    pub feedback: String,
    pub feedback_error: bool,
}

#[derive(Debug, Clone)]
pub(super) enum Reply {
    Status(Result<(browser_host::HostStatus, String), String>),
    Prepared(Result<browser_host::SetupOutcome, String>),
    Uninstalled(Result<browser_host::UninstallReport, String>),
    OpenedDir(Result<String, String>),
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
                    let status = browser_host::status(&store).map_err(|e| format!("{e:#}"))?;
                    let dir = browser_host::extension_dir_path(&store)
                        .to_string_lossy()
                        .into_owned();
                    Ok((status, dir))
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

    pub(super) fn open_browser_extension_dir(&mut self) -> Task<Message> {
        if self.exiting {
            return Task::none();
        }
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                tokio::task::spawn_blocking(move || {
                    browser_host::open_extension_dir(&store)
                        .map(|path| path.to_string_lossy().into_owned())
                        .map_err(|e| format!("{e:#}"))
                })
                .await
                .map_err(|error| error.to_string())?
            },
            |result| Message::BrowserExtensionDone(Box::new(Reply::OpenedDir(result))),
        )
    }

    pub(super) fn finish_browser_extension(&mut self, reply: Reply) -> Task<Message> {
        match reply {
            Reply::Status(result) => {
                if let Ok((status, dir)) = result {
                    self.browser_extension.loaded = true;
                    self.browser_extension.installed =
                        status.manifest_exists && !status.registered_targets.is_empty();
                    if self.browser_extension.extension_dir.is_empty() {
                        self.browser_extension.extension_dir = dir;
                    }
                }
            }
            Reply::Prepared(result) => {
                self.browser_extension.busy = false;
                match result {
                    Ok(outcome) => {
                        let dir = outcome.extension_dir.to_string_lossy().into_owned();
                        self.browser_extension.loaded = true;
                        self.browser_extension.installed = true;
                        self.browser_extension.guide_open = true;
                        self.browser_extension.extension_dir = dir.clone();
                        self.browser_extension.feedback_error = false;
                        let message = if let Some(opened) = outcome.opened_browser {
                            match self.presentation_language {
                                Language::SimplifiedChinese => format!(
                                    "已在 {} 打开扩展管理页（{}），插件目录已复制到剪贴板；请在浏览器中开启「开发者模式」→「加载已解压的扩展程序」并选择下方目录。",
                                    opened.browser_name, opened.extensions_url
                                ),
                                Language::English => format!(
                                    "Opened {} ({}) and copied the extension folder path. Enable \"Developer mode\" → \"Load unpacked\" and select the folder below.",
                                    opened.browser_name, opened.extensions_url
                                ),
                            }
                        } else {
                            let reason = outcome.browser_error.as_deref().unwrap_or("");
                            match self.presentation_language {
                                Language::SimplifiedChinese => format!(
                                    "本地桥接已注册且插件目录已复制到剪贴板；请手动打开 chrome://extensions/ 并加载下方目录{}",
                                    if reason.is_empty() {
                                        String::new()
                                    } else {
                                        format!("（{reason}）")
                                    }
                                ),
                                Language::English => format!(
                                    "Native bridge registered and extension folder path copied; open chrome://extensions/ manually and load the folder below{}",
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
                        return desktop_runtime::clipboard::write(dir).discard();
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
            Reply::OpenedDir(result) => match result {
                Ok(dir) => {
                    self.browser_extension.extension_dir = dir;
                }
                Err(error) => {
                    self.show_notice(error, true);
                }
            },
        }
        Task::none()
    }
}
