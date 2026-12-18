//! Unified Git-versioned plugin page state, async Git snapshot actions, and UI projection.

use super::*;
use peko_client_core::{
    network::Route,
    plugins::{
        DEFAULT_PLUGIN_STORE_SLUG, InstallPluginOptions, ManagedPluginView, PEKO_CHROME_PLUGIN_ID,
        PluginCheckReport, PluginKind, PluginStoreCatalogCache, PluginUpdateReport, VersionTrack,
        check_all_plugin_updates, check_plugin_update, install_plugin_from_source,
        managed_plugin_dir, refresh_plugin_store_catalog, short_sha, switch_plugin_ref,
        update_all_plugins, update_plugin,
    },
};
use peko_desktop_protocol::{ManagedPluginItem, Text as SharedString, UiData};
use std::time::Duration;

#[derive(Clone, Debug)]
pub(super) struct LoadedPlugins {
    pub items: Vec<ManagedPluginView>,
    pub store_sources: Vec<String>,
    pub store_updated_at: Option<u64>,
}

#[derive(Debug)]
pub(super) struct State {
    pub loaded: bool,
    pub items: Vec<ManagedPluginView>,
    pub tab: String,
    pub search: String,
    pub source_input: String,
    pub filter: String,
    pub busy: bool,
    pub checking: bool,
    pub busy_plugin_id: Option<String>,
    pub error: String,
    pub status: String,
    pub store_loaded: bool,
    pub store_busy: bool,
    pub store_error: String,
    pub store_status: String,
    pub store_source_input: String,
    pub store_sources: Vec<String>,
    pub store_updated_at: Option<u64>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            loaded: false,
            items: Vec::new(),
            tab: "store".to_owned(),
            search: String::new(),
            source_input: String::new(),
            filter: "all".to_owned(),
            busy: false,
            checking: false,
            busy_plugin_id: None,
            error: String::new(),
            status: String::new(),
            store_loaded: false,
            store_busy: false,
            store_error: String::new(),
            store_status: String::new(),
            store_source_input: String::new(),
            store_sources: vec![DEFAULT_PLUGIN_STORE_SLUG.to_owned()],
            store_updated_at: None,
        }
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
    tokio::task::spawn_blocking(|| {
        Store::default_root()
            .map(|root| Store { root })
            .map_err(|err| format!("{err:#}"))
    })
    .await
    .map_err(|err| err.to_string())?
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn build_ref_choices(
    view: &ManagedPluginView,
    language: Language,
) -> (Vec<SharedString>, Vec<SharedString>, SharedString) {
    let Some(git) = &view.git else {
        return (Vec::new(), Vec::new(), SharedString::default());
    };

    let mut values: Vec<String> = Vec::new();
    let mut labels: Vec<String> = Vec::new();

    values.push("latest".to_owned());
    labels.push(
        language
            .text(
                "自动最新（优先稳定标签）",
                "Auto latest (prefer stable tag)",
            )
            .to_owned(),
    );

    let mut tags = git.available_tags.clone();
    if let VersionTrack::Tag { name } = &git.track
        && !tags.iter().any(|t| t == name)
    {
        tags.insert(0, name.clone());
    }
    for tag in tags {
        values.push(format!("tag:{tag}"));
        labels.push(match language {
            Language::SimplifiedChinese => format!("标签 {tag}"),
            Language::English => format!("Tag {tag}"),
        });
    }

    let mut branches = git.available_branches.clone();
    if let VersionTrack::Branch { name } = &git.track
        && !branches.iter().any(|b| b == name)
    {
        branches.insert(0, name.clone());
    }
    for branch in branches {
        values.push(format!("branch:{branch}"));
        labels.push(match language {
            Language::SimplifiedChinese => format!("分支 {branch}"),
            Language::English => format!("Branch {branch}"),
        });
    }

    if let VersionTrack::Commit { sha } = &git.track {
        values.push(format!("commit:{sha}"));
        labels.push(match language {
            Language::SimplifiedChinese => format!("提交 {}", short_sha(sha)),
            Language::English => format!("Commit {}", short_sha(sha)),
        });
    }

    let active_key = git.track.selection_key();
    let selected_label = values
        .iter()
        .position(|v| v == &active_key)
        .and_then(|idx| labels.get(idx))
        .cloned()
        .unwrap_or_else(|| labels.first().cloned().unwrap_or_default());

    (
        values.into_iter().map(SharedString::from).collect(),
        labels.into_iter().map(SharedString::from).collect(),
        SharedString::from(selected_label),
    )
}

fn format_plugin_item(
    view: &ManagedPluginView,
    language: Language,
    busy_id: Option<&str>,
    bridge_installed: bool,
) -> ManagedPluginItem {
    let kind = view.kind.as_str();
    let kind_label = match view.kind {
        PluginKind::ImportPlugin => language.text("导入插件", "Import Plugin"),
        PluginKind::BrowserExtension => language.text("浏览器扩展", "Browser Extension"),
        PluginKind::Generic => language.text("通用插件", "Git Plugin"),
    };

    let active = match view.kind {
        PluginKind::ImportPlugin => view.approved && view.enabled,
        PluginKind::BrowserExtension | PluginKind::Generic => view.installed,
    };

    let (status_label, status_tone) = if !view.installed {
        (language.text("未安装", "Not installed"), 4)
    } else if view.kind == PluginKind::ImportPlugin {
        if active {
            (language.text("已启用", "Enabled"), 1)
        } else if view.approved {
            (language.text("已禁用", "Disabled"), 4)
        } else {
            (language.text("待启用", "Pending"), 2)
        }
    } else if view.update_available {
        (language.text("有更新", "Update available"), 0)
    } else {
        (language.text("已安装", "Installed"), 1)
    };

    let source_label = view
        .git
        .as_ref()
        .map(|g| g.source.display_source(None))
        .unwrap_or_else(|| view.source_input.clone());

    let mut detail_parts = vec![view.id.clone()];
    if !source_label.is_empty() {
        detail_parts.push(source_label.clone());
    }
    if !view.schemes.is_empty() {
        detail_parts.push(
            view.schemes
                .iter()
                .map(|s| format!("{s}://"))
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if !view.allowed_hosts.is_empty() {
        detail_parts.push(view.allowed_hosts.join(", "));
    }

    let storage_summary = if view.installed {
        let size_str = format_bytes(view.total_bytes);
        match language {
            Language::SimplifiedChinese => {
                if view.git.is_some() {
                    format!(
                        "{} 个文件 · {} · 仅保留当前版本（无 .git）",
                        view.file_count, size_str
                    )
                } else {
                    format!("{} 个文件 · {} · 本地快照", view.file_count, size_str)
                }
            }
            Language::English => {
                if view.git.is_some() {
                    format!(
                        "{} files · {} · snapshot only (no .git)",
                        view.file_count, size_str
                    )
                } else {
                    format!("{} files · {} · local snapshot", view.file_count, size_str)
                }
            }
        }
    } else {
        String::new()
    };

    let (track_label, current_ref, latest_ref) = if let Some(git) = &view.git {
        let track_lbl = match &git.track {
            VersionTrack::Latest => language.text("自动最新", "Latest").to_owned(),
            VersionTrack::Branch { name } => match language {
                Language::SimplifiedChinese => format!("分支 {name}"),
                Language::English => format!("Branch {name}"),
            },
            VersionTrack::Tag { name } => match language {
                Language::SimplifiedChinese => format!("标签 {name}"),
                Language::English => format!("Tag {name}"),
            },
            VersionTrack::Commit { sha } => match language {
                Language::SimplifiedChinese => format!("提交 {}", short_sha(sha)),
                Language::English => format!("Commit {}", short_sha(sha)),
            },
        };
        let cur = if git.installed_ref.is_empty() {
            short_sha(&git.installed_commit).to_owned()
        } else {
            format!(
                "{} ({})",
                git.installed_ref,
                short_sha(&git.installed_commit)
            )
        };
        let lat = match (&git.latest_ref, &git.latest_commit) {
            (Some(r), Some(c)) => format!("{r} ({})", short_sha(c)),
            (Some(r), None) => r.clone(),
            (None, Some(c)) => short_sha(c).to_owned(),
            (None, None) => String::new(),
        };
        (track_lbl, cur, lat)
    } else {
        (String::new(), String::new(), String::new())
    };

    let (ref_values, ref_options, selected_ref_label) = build_ref_choices(view, language);

    ManagedPluginItem {
        id: view.id.as_str().into(),
        kind: kind.into(),
        kind_label: kind_label.into(),
        name: view.name.as_str().into(),
        version: view.version.as_str().into(),
        description: view.description.as_str().into(),
        installed: view.installed,
        builtin: view.builtin,
        active,
        before_activate: view.before_activate,
        status_label: status_label.into(),
        status_tone,
        source_label: source_label.into(),
        repo_url: view.repo_url.as_deref().unwrap_or("").into(),
        install_path: view.install_path.as_deref().unwrap_or("").into(),
        storage_summary: storage_summary.into(),
        git_managed: view.installed && view.git.is_some(),
        track_label: track_label.into(),
        current_ref: current_ref.into(),
        latest_ref: latest_ref.into(),
        update_available: view.update_available,
        busy: busy_id == Some(view.id.as_str()),
        bridge_ready: view.kind == PluginKind::BrowserExtension && bridge_installed,
        detail: detail_parts.join(" · ").into(),
        ref_values: ref_values.into(),
        ref_options: ref_options.into(),
        selected_ref_label,
        in_store: view.in_store,
        author: view.author.as_str().into(),
        tags: view.tags.join(" · ").into(),
        store_source: view.store_source.as_str().into(),
        official: view.official,
        homepage: view.homepage.as_deref().unwrap_or("").into(),
        catalog_version: view.catalog_version.as_str().into(),
    }
}

fn matches_plugin_search(view: &ManagedPluginView, query: &str) -> bool {
    let contains = |haystack: &str| haystack.to_lowercase().contains(query);
    contains(&view.id)
        || contains(&view.name)
        || contains(&view.description)
        || contains(&view.author)
        || contains(&view.source_input)
        || view.repo_url.as_deref().is_some_and(contains)
        || view.tags.iter().any(|tag| contains(tag))
}

fn format_store_updated_label(updated_at: Option<u64>, language: Language) -> String {
    updated_at
        .and_then(|secs| i64::try_from(secs).ok())
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map(|ts| {
            let formatted = ts
                .with_timezone(&chrono::Local)
                .format("%m-%d %H:%M")
                .to_string();
            match language {
                Language::SimplifiedChinese => format!("目录同步于 {formatted}"),
                Language::English => format!("Synced {formatted}"),
            }
        })
        .unwrap_or_else(|| language.text("内置官方目录", "Built-in catalog").to_owned())
}

impl App {
    pub(super) fn plugin_download_routes(&self) -> Vec<Route> {
        peko_client_core::network::routes(
            self.snapshot.running.then_some(self.settings.mixed_port),
            None,
        )
    }

    pub(super) fn reload_managed_plugins(&mut self) -> Task<Message> {
        let engine = self.engine.clone();
        let language = self.presentation_language;
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                tokio::task::spawn_blocking(move || {
                    let items = store
                        .list_managed_plugins_with_store(language)
                        .map_err(|err| format!("{err:#}"))?;
                    let store_sources = store
                        .load_plugin_store_sources()
                        .unwrap_or_else(|_| vec![DEFAULT_PLUGIN_STORE_SLUG.to_owned()]);
                    let store_updated_at = store
                        .load_plugin_store_catalog()
                        .ok()
                        .and_then(|cache| cache.updated_at);
                    Ok(LoadedPlugins {
                        items,
                        store_sources,
                        store_updated_at,
                    })
                })
                .await
                .map_err(|err| err.to_string())?
            },
            Message::PluginsLoaded,
        )
    }

    pub(super) fn handle_plugin_tab(&mut self, tab: &str) -> Task<Message> {
        let next = if tab == "installed" {
            "installed"
        } else {
            "store"
        };
        if self.plugins.tab != next {
            self.plugins.tab = next.to_owned();
        }
        let protected =
            self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some();
        if next == "store" && !self.plugins.store_loaded && !self.plugins.store_busy && !protected {
            return self.refresh_plugin_store();
        }
        Task::none()
    }

    pub(super) fn refresh_plugin_store(&mut self) -> Task<Message> {
        if self.exiting || self.plugins.store_busy {
            return Task::none();
        }
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            return Task::none();
        }
        self.plugins.store_busy = true;
        self.plugins.store_error.clear();
        self.plugins.store_status.clear();
        let engine = self.engine.clone();
        let routes = self.plugin_download_routes();
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                refresh_plugin_store_catalog(&store, &routes)
                    .await
                    .map_err(|err| format!("{err:#}"))
            },
            Message::PluginStoreRefreshed,
        )
    }

    pub(super) fn add_plugin_store_source(&mut self, source: &str) -> Task<Message> {
        if self.exiting || self.plugins.store_busy {
            return Task::none();
        }
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            return Task::none();
        }
        let target = if !source.trim().is_empty() {
            source.trim().to_owned()
        } else {
            self.plugins.store_source_input.trim().to_owned()
        };
        if target.is_empty() {
            self.plugins.store_error = self
                .presentation_language
                .text(
                    "请输入商店源仓库（如 owner/repo 或 HTTPS URL）",
                    "Enter a store source repository (e.g. owner/repo or HTTPS URL)",
                )
                .to_owned();
            return Task::none();
        }
        self.plugins.store_busy = true;
        self.plugins.store_error.clear();
        self.plugins.store_status.clear();
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                tokio::task::spawn_blocking(move || {
                    store
                        .add_plugin_store_source(&target)
                        .map_err(|err| format!("{err:#}"))
                })
                .await
                .map_err(|err| err.to_string())?
            },
            Message::PluginStoreSourcesUpdated,
        )
    }

    pub(super) fn remove_plugin_store_source(&mut self, source: &str) -> Task<Message> {
        if self.exiting || self.plugins.store_busy {
            return Task::none();
        }
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            return Task::none();
        }
        let target = source.trim().to_owned();
        if target.is_empty() {
            return Task::none();
        }
        self.plugins.store_busy = true;
        self.plugins.store_error.clear();
        self.plugins.store_status.clear();
        let engine = self.engine.clone();
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                tokio::task::spawn_blocking(move || {
                    store
                        .remove_plugin_store_source(&target)
                        .map_err(|err| format!("{err:#}"))
                })
                .await
                .map_err(|err| err.to_string())?
            },
            Message::PluginStoreSourcesUpdated,
        )
    }

    pub(super) fn handle_plugin_page_action(&mut self, action: &str, value: &str) -> Task<Message> {
        if self.exiting {
            return Task::none();
        }
        let protected =
            self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some();

        match action {
            "open-root" => {
                let engine = self.engine.clone();
                let language = self.presentation_language;
                return Task::perform(
                    async move {
                        let store = resolve_store(engine).await?;
                        tokio::task::spawn_blocking(move || {
                            let dir = store.plugins_root_dir().map_err(|err| format!("{err:#}"))?;
                            peko_desktop_shell::platform::open_directory(&dir)
                                .map_err(|err| format!("{err:#}"))?;
                            Ok(language
                                .text("已打开插件目录", "Opened plugins directory")
                                .to_owned())
                        })
                        .await
                        .map_err(|err| err.to_string())?
                    },
                    move |result| Message::PluginActionDone(false, result),
                );
            }
            "open-dir" => {
                let plugin_id = value.trim().to_owned();
                if plugin_id.is_empty() {
                    return Task::none();
                }
                let engine = self.engine.clone();
                let language = self.presentation_language;
                return Task::perform(
                    async move {
                        let store = resolve_store(engine).await?;
                        tokio::task::spawn_blocking(move || {
                            let dir = managed_plugin_dir(&store, &plugin_id)
                                .map_err(|err| format!("{err:#}"))?;
                            peko_desktop_shell::platform::open_directory(&dir)
                                .map_err(|err| format!("{err:#}"))?;
                            Ok(language
                                .text("已打开插件本地目录", "Opened plugin directory")
                                .to_owned())
                        })
                        .await
                        .map_err(|err| err.to_string())?
                    },
                    move |result| Message::PluginActionDone(false, result),
                );
            }
            "open-repo" => {
                let url = value.trim().to_owned();
                if url.is_empty() {
                    return Task::none();
                }
                if !url.starts_with("https://") {
                    let msg = self
                        .presentation_language
                        .text(
                            "仅允许打开 HTTPS 插件仓库地址",
                            "Only HTTPS plugin repository URLs can be opened",
                        )
                        .to_owned();
                    self.plugins.error = msg.clone();
                    self.show_notice(msg, true);
                    return Task::none();
                }
                let failure = self
                    .presentation_language
                    .text("无法打开插件仓库页面", "Could not open plugin repository");
                return Task::perform(
                    async move {
                        match tokio::task::spawn_blocking(move || platform::open_url(&url)).await {
                            Ok(res) => res.map_err(|err| err.to_string()),
                            Err(err) => Err(err.to_string()),
                        }
                    },
                    move |result| Message::ExternalPageOpened(failure, result),
                );
            }
            "bridge-install" => return self.install_browser_extension(),
            "bridge-uninstall" => return self.uninstall_browser_extension(),
            "use" => {
                if protected {
                    return Task::none();
                }
                let can_use = self.plugins.items.iter().any(|item| {
                    item.id == value
                        && item.installed
                        && item.kind == PluginKind::ImportPlugin
                        && item.approved
                        && item.enabled
                });
                if can_use {
                    self.page = Page::Profiles;
                    self.open_import_with_plugin(Some(value));
                }
                return Task::none();
            }
            "install" => {
                if self.plugins.busy || self.plugins.checking || protected {
                    return Task::none();
                }
                let target_source = if !value.trim().is_empty() {
                    value.trim().to_owned()
                } else {
                    self.plugins.source_input.trim().to_owned()
                };
                if target_source.is_empty() {
                    self.plugins.error = self
                        .presentation_language
                        .text(
                            "请输入 Git 仓库（如 Ive4/Peko-Chrome-Plugin）或本地插件目录",
                            "Enter a Git repository (e.g. Ive4/Peko-Chrome-Plugin) or local directory",
                        )
                        .to_owned();
                    return Task::none();
                }
                self.plugins.busy = true;
                self.plugins.busy_plugin_id =
                    (!value.trim().is_empty()).then(|| value.trim().to_owned());
                self.plugins.error.clear();
                self.plugins.status.clear();
                let engine = self.engine.clone();
                let routes = self.plugin_download_routes();
                return Task::perform(
                    async move {
                        let store = resolve_store(engine).await?;
                        install_plugin_from_source(
                            &store,
                            &target_source,
                            InstallPluginOptions {
                                enable_import_plugin: true,
                                ..Default::default()
                            },
                            &routes,
                        )
                        .await
                        .map_err(|err| format!("{err:#}"))
                    },
                    Message::PluginInstalled,
                );
            }
            "check" | "check-all" => {
                if self.plugins.busy || self.plugins.checking || protected {
                    return Task::none();
                }
                self.plugins.checking = true;
                self.plugins.error.clear();
                self.plugins.status.clear();
                let plugin_id = (action == "check" && !value.trim().is_empty())
                    .then(|| value.trim().to_owned());
                if let Some(id) = &plugin_id {
                    self.plugins.busy_plugin_id = Some(id.clone());
                }
                let engine = self.engine.clone();
                let routes = self.plugin_download_routes();
                return Task::perform(
                    async move {
                        let store = resolve_store(engine).await?;
                        if let Some(id) = plugin_id {
                            let report = check_plugin_update(&store, &id, &routes)
                                .await
                                .map_err(|err| format!("{err:#}"))?;
                            Ok(vec![report])
                        } else {
                            check_all_plugin_updates(&store, &routes)
                                .await
                                .map_err(|err| format!("{err:#}"))
                        }
                    },
                    Message::PluginChecked,
                );
            }
            "update" | "update-all" => {
                if self.plugins.busy || self.plugins.checking || protected {
                    return Task::none();
                }
                self.plugins.busy = true;
                self.plugins.error.clear();
                self.plugins.status.clear();
                let plugin_id = (action == "update" && !value.trim().is_empty())
                    .then(|| value.trim().to_owned());
                if let Some(id) = &plugin_id {
                    self.plugins.busy_plugin_id = Some(id.clone());
                }
                let engine = self.engine.clone();
                let routes = self.plugin_download_routes();
                return Task::perform(
                    async move {
                        let store = resolve_store(engine).await?;
                        if let Some(id) = plugin_id {
                            let report = update_plugin(&store, &id, false, true, &routes)
                                .await
                                .map_err(|err| format!("{err:#}"))?;
                            Ok(vec![report])
                        } else {
                            update_all_plugins(&store, false, true, &routes)
                                .await
                                .map_err(|err| format!("{err:#}"))
                        }
                    },
                    Message::PluginUpdated,
                );
            }
            "toggle" => {
                if self.plugins.busy || self.plugins.checking || protected {
                    return Task::none();
                }
                let plugin_id = value.trim().to_owned();
                if plugin_id.is_empty() {
                    return Task::none();
                }
                self.plugins.busy = true;
                self.plugins.busy_plugin_id = Some(plugin_id.clone());
                self.plugins.error.clear();
                self.plugins.status.clear();
                let next_enabled = self
                    .plugins
                    .items
                    .iter()
                    .find(|item| item.id == plugin_id)
                    .map(|item| !(item.approved && item.enabled))
                    .unwrap_or(true);
                let engine = self.engine.clone();
                let language = self.presentation_language;
                return Task::perform(
                    async move {
                        let store = resolve_store(engine).await?;
                        tokio::task::spawn_blocking(move || {
                            let updated = store
                                .set_import_plugin_enabled(&plugin_id, next_enabled)
                                .map_err(|err| format!("{err:#}"))?;
                            Ok(if updated.is_active() {
                                match language {
                                    Language::SimplifiedChinese => {
                                        format!("已启用插件：{}", updated.manifest.name)
                                    }
                                    Language::English => {
                                        format!("Enabled plugin: {}", updated.manifest.name)
                                    }
                                }
                            } else {
                                match language {
                                    Language::SimplifiedChinese => {
                                        format!("已禁用插件：{}", updated.manifest.name)
                                    }
                                    Language::English => {
                                        format!("Disabled plugin: {}", updated.manifest.name)
                                    }
                                }
                            })
                        })
                        .await
                        .map_err(|err| err.to_string())?
                    },
                    move |result| Message::PluginActionDone(true, result),
                );
            }
            "remove" => {
                if self.plugins.busy || self.plugins.checking || protected {
                    return Task::none();
                }
                let plugin_id = value.trim().to_owned();
                if plugin_id.is_empty() {
                    return Task::none();
                }
                self.plugins.busy = true;
                self.plugins.busy_plugin_id = Some(plugin_id.clone());
                self.plugins.error.clear();
                self.plugins.status.clear();
                let removed_name = self
                    .plugins
                    .items
                    .iter()
                    .find(|item| item.id == plugin_id)
                    .map(|item| item.name.clone())
                    .unwrap_or_else(|| plugin_id.clone());
                let engine = self.engine.clone();
                let language = self.presentation_language;
                return Task::perform(
                    async move {
                        let store = resolve_store(engine).await?;
                        tokio::task::spawn_blocking(move || {
                            store
                                .remove_managed_plugin(&plugin_id)
                                .map_err(|err| format!("{err:#}"))?;
                            Ok(match language {
                                Language::SimplifiedChinese => {
                                    format!("已卸载插件：{removed_name}")
                                }
                                Language::English => format!("Removed plugin: {removed_name}"),
                            })
                        })
                        .await
                        .map_err(|err| err.to_string())?
                    },
                    move |result| Message::PluginActionDone(true, result),
                );
            }
            _ => {}
        }
        Task::none()
    }

    pub(super) fn handle_plugin_switch_ref(
        &mut self,
        plugin_id: &str,
        ref_key: &str,
    ) -> Task<Message> {
        if self.exiting || self.plugins.busy || self.plugins.checking {
            return Task::none();
        }
        if self.settings.claude_protection.is_some() || self.claude.protection_pending.is_some() {
            return Task::none();
        }
        let track = match VersionTrack::parse_selection_key(ref_key) {
            Ok(track) => track,
            Err(err) => {
                self.plugins.error = format!("{err:#}");
                return Task::none();
            }
        };
        let plugin_id = plugin_id.trim().to_owned();
        if plugin_id.is_empty() {
            return Task::none();
        }
        self.plugins.busy = true;
        self.plugins.busy_plugin_id = Some(plugin_id.clone());
        self.plugins.error.clear();
        self.plugins.status.clear();
        let engine = self.engine.clone();
        let routes = self.plugin_download_routes();
        Task::perform(
            async move {
                let store = resolve_store(engine).await?;
                switch_plugin_ref(&store, &plugin_id, track, true, &routes)
                    .await
                    .map_err(|err| format!("{err:#}"))
            },
            Message::PluginSwitched,
        )
    }

    pub(super) fn finish_plugins_loaded(&mut self, result: Result<LoadedPlugins, String>) {
        self.plugins.loaded = true;
        match result {
            Ok(loaded) => {
                self.plugins.items = loaded.items;
                if !loaded.store_sources.is_empty() {
                    self.plugins.store_sources = loaded.store_sources;
                }
                if loaded.store_updated_at.is_some() {
                    self.plugins.store_updated_at = loaded.store_updated_at;
                }
            }
            Err(err) => {
                self.plugins.error = err;
            }
        }
    }

    pub(super) fn finish_plugin_store_refreshed(
        &mut self,
        result: Result<PluginStoreCatalogCache, String>,
    ) -> Task<Message> {
        self.plugins.store_busy = false;
        match result {
            Ok(cache) => {
                self.plugins.store_loaded = true;
                if !cache.sources.is_empty() {
                    self.plugins.store_sources = cache.sources;
                }
                self.plugins.store_updated_at = cache.updated_at;
                let count = cache.entries.len();
                if cache.warnings.is_empty() {
                    self.plugins.store_error.clear();
                    self.plugins.store_status = match self.presentation_language {
                        Language::SimplifiedChinese => {
                            format!("插件商店目录已刷新，共 {count} 个可用插件")
                        }
                        Language::English => {
                            format!("Plugin store refreshed ({count} catalog plugins)")
                        }
                    };
                } else {
                    self.plugins.store_status.clear();
                    self.plugins.store_error = cache.warnings.join("；");
                }
                self.reload_managed_plugins()
            }
            Err(err) => {
                self.plugins.store_error = err.clone();
                self.show_notice(err, true);
                Task::none()
            }
        }
    }

    pub(super) fn finish_plugin_store_sources_updated(
        &mut self,
        result: Result<Vec<String>, String>,
    ) -> Task<Message> {
        self.plugins.store_busy = false;
        match result {
            Ok(sources) => {
                self.plugins.store_error.clear();
                self.plugins.store_source_input.clear();
                self.plugins.store_sources = sources;
                self.plugins.store_status = self
                    .presentation_language
                    .text(
                        "商店源已更新，正在刷新目录…",
                        "Store sources updated; refreshing catalog…",
                    )
                    .to_owned();
                self.refresh_plugin_store()
            }
            Err(err) => {
                self.plugins.store_error = err.clone();
                self.show_notice(err, true);
                Task::none()
            }
        }
    }

    pub(super) fn finish_plugin_installed(
        &mut self,
        result: Result<ManagedPluginView, String>,
    ) -> Task<Message> {
        self.plugins.busy = false;
        self.plugins.busy_plugin_id = None;
        match result {
            Ok(installed) => {
                self.plugins.source_input.clear();
                self.plugins.error.clear();
                if !installed.in_store {
                    self.plugins.tab = "installed".to_owned();
                }
                let msg = match self.presentation_language {
                    Language::SimplifiedChinese => {
                        if installed.kind == PluginKind::BrowserExtension {
                            format!(
                                "已安装「{}」当前版本（无 .git 冗余数据），可在浏览器加载本地目录",
                                installed.name
                            )
                        } else {
                            format!("已安装插件：{}", installed.name)
                        }
                    }
                    Language::English => {
                        if installed.kind == PluginKind::BrowserExtension {
                            format!(
                                "Installed {} snapshot (no .git history); load the local directory in your browser",
                                installed.name
                            )
                        } else {
                            format!("Installed plugin: {}", installed.name)
                        }
                    }
                };
                self.plugins.status = msg.clone();
                self.show_notice(msg, false);
                self.reload_managed_plugins()
            }
            Err(err) => {
                self.plugins.error = err.clone();
                self.show_notice(err, true);
                Task::none()
            }
        }
    }

    pub(super) fn finish_plugin_checked(
        &mut self,
        result: Result<Vec<PluginCheckReport>, String>,
    ) -> Task<Message> {
        self.plugins.checking = false;
        self.plugins.busy_plugin_id = None;
        match result {
            Ok(reports) => {
                self.plugins.error.clear();
                let updates = reports.iter().filter(|r| r.update_available).count();
                let msg = match self.presentation_language {
                    Language::SimplifiedChinese => {
                        if reports.is_empty() {
                            "当前没有托管的 Git 插件".to_owned()
                        } else if updates == 0 {
                            "所有 Git 插件均为当前跟踪目标的最新版本".to_owned()
                        } else {
                            format!("检查完成：发现 {updates} 个插件有新版本可用")
                        }
                    }
                    Language::English => {
                        if reports.is_empty() {
                            "No Git-managed plugins installed".to_owned()
                        } else if updates == 0 {
                            "All Git plugins are up to date".to_owned()
                        } else {
                            format!("Check complete: {updates} plugin update(s) available")
                        }
                    }
                };
                self.plugins.status = msg.clone();
                self.show_notice(msg, false);
                self.reload_managed_plugins()
            }
            Err(err) => {
                self.plugins.error = err.clone();
                self.show_notice(err, true);
                Task::none()
            }
        }
    }

    pub(super) fn finish_plugin_updated(
        &mut self,
        result: Result<Vec<PluginUpdateReport>, String>,
    ) -> Task<Message> {
        self.plugins.busy = false;
        self.plugins.busy_plugin_id = None;
        match result {
            Ok(reports) => {
                self.plugins.error.clear();
                let updated: Vec<&PluginUpdateReport> =
                    reports.iter().filter(|r| r.updated).collect();
                let has_browser_update = updated
                    .iter()
                    .any(|r| r.kind == PluginKind::BrowserExtension);
                let msg = match self.presentation_language {
                    Language::SimplifiedChinese => {
                        if updated.is_empty() {
                            "插件已是最新版本，无需重新下载".to_owned()
                        } else if has_browser_update {
                            format!(
                                "已更新 {} 个插件到最新快照（无 .git）；浏览器扩展请在扩展页点击「重新加载」生效",
                                updated.len()
                            )
                        } else {
                            format!("已更新 {} 个插件到最新快照（无 .git）", updated.len())
                        }
                    }
                    Language::English => {
                        if updated.is_empty() {
                            "Plugins are already up to date".to_owned()
                        } else if has_browser_update {
                            format!(
                                "Updated {} plugin(s) cleanly (no .git); click Reload in chrome://extensions/ for browser extensions",
                                updated.len()
                            )
                        } else {
                            format!("Updated {} plugin(s) cleanly (no .git)", updated.len())
                        }
                    }
                };
                self.plugins.status = msg.clone();
                self.show_notice(msg, false);
                self.reload_managed_plugins()
            }
            Err(err) => {
                self.plugins.error = err.clone();
                self.show_notice(err, true);
                Task::none()
            }
        }
    }

    pub(super) fn finish_plugin_switched(
        &mut self,
        result: Result<ManagedPluginView, String>,
    ) -> Task<Message> {
        self.plugins.busy = false;
        self.plugins.busy_plugin_id = None;
        match result {
            Ok(view) => {
                self.plugins.error.clear();
                let ref_label = view
                    .git
                    .as_ref()
                    .map(|g| g.installed_ref.clone())
                    .unwrap_or_else(|| view.version.clone());
                let msg = match self.presentation_language {
                    Language::SimplifiedChinese => {
                        format!(
                            "已将「{}」切换至版本 {}（仅保留当前快照）",
                            view.name, ref_label
                        )
                    }
                    Language::English => {
                        format!("Switched {} to {} (snapshot only)", view.name, ref_label)
                    }
                };
                self.plugins.status = msg.clone();
                self.show_notice(msg, false);
                self.reload_managed_plugins()
            }
            Err(err) => {
                self.plugins.error = err.clone();
                self.show_notice(err, true);
                Task::none()
            }
        }
    }

    pub(super) fn finish_plugin_action(
        &mut self,
        mutated: bool,
        result: Result<String, String>,
    ) -> Task<Message> {
        if mutated {
            self.plugins.busy = false;
            self.plugins.busy_plugin_id = None;
        }
        match result {
            Ok(msg) => {
                self.plugins.error.clear();
                self.plugins.status = msg.clone();
                self.show_notice(msg, false);
                if mutated {
                    self.reload_managed_plugins()
                } else {
                    Task::none()
                }
            }
            Err(err) => {
                self.plugins.error = err.clone();
                self.show_notice(err, true);
                Task::none()
            }
        }
    }

    pub(super) fn present_plugins(&self, data: &UiData) {
        let language = self.presentation_language;
        let state = &self.plugins;

        let installed_count = state.items.iter().filter(|item| item.installed).count() as i32;
        let store_count = state.items.iter().filter(|item| item.in_store).count() as i32;
        let update_count = state
            .items
            .iter()
            .filter(|item| item.installed && item.update_available)
            .count();
        let update_badge = if update_count > 0 {
            update_count.to_string()
        } else {
            String::new()
        };
        let active_tab = if state.tab == "installed" {
            "installed"
        } else {
            "store"
        };
        let updated_label = format_store_updated_label(state.store_updated_at, language);

        data.set_plugins_total_count(state.items.len() as i32);
        data.set_plugins_installed_count(installed_count);
        data.set_plugins_store_count(store_count);
        if data.get_plugins_tab().as_str() != active_tab {
            data.set_plugins_tab(active_tab.into());
        }
        if data.get_plugins_search().as_str() != state.search.as_str() {
            data.set_plugins_search(state.search.as_str().into());
        }
        if data.get_plugins_update_count().as_str() != update_badge.as_str() {
            data.set_plugins_update_count(update_badge.into());
        }
        if data.get_plugins_source_input().as_str() != state.source_input.as_str() {
            data.set_plugins_source_input(state.source_input.as_str().into());
        }
        if data.get_plugins_filter().as_str() != state.filter.as_str() {
            data.set_plugins_filter(state.filter.as_str().into());
        }
        data.set_plugins_busy(state.busy);
        data.set_plugins_checking(state.checking);
        data.set_plugins_store_busy(state.store_busy);
        if data.get_plugins_store_error().as_str() != state.store_error.as_str() {
            data.set_plugins_store_error(state.store_error.as_str().into());
        }
        if data.get_plugins_store_status().as_str() != state.store_status.as_str() {
            data.set_plugins_store_status(state.store_status.as_str().into());
        }
        if data.get_plugins_store_source_input().as_str() != state.store_source_input.as_str() {
            data.set_plugins_store_source_input(state.store_source_input.as_str().into());
        }
        data.set_plugins_store_sources(presentation::model(
            data.get_plugins_store_sources(),
            state
                .store_sources
                .iter()
                .map(|src| SharedString::from(src.as_str()))
                .collect(),
        ));
        if data.get_plugins_store_updated_at().as_str() != updated_label.as_str() {
            data.set_plugins_store_updated_at(updated_label.into());
        }
        if data.get_plugins_error().as_str() != state.error.as_str() {
            data.set_plugins_error(state.error.as_str().into());
        }
        if data.get_plugins_status().as_str() != state.status.as_str() {
            data.set_plugins_status(state.status.as_str().into());
        }

        let chrome_ext = state
            .items
            .iter()
            .find(|item| item.id == PEKO_CHROME_PLUGIN_ID && item.installed)
            .or_else(|| {
                state
                    .items
                    .iter()
                    .find(|item| item.kind == PluginKind::BrowserExtension && item.installed)
            });
        let ext_path = chrome_ext
            .and_then(|item| item.install_path.as_deref())
            .unwrap_or("");
        let ext_version = chrome_ext
            .map(|item| {
                if let Some(git) = &item.git
                    && !git.installed_ref.is_empty()
                {
                    format!("{} ({})", item.version, git.installed_ref)
                } else {
                    item.version.clone()
                }
            })
            .unwrap_or_default();
        if data.get_browser_ext_local_path().as_str() != ext_path {
            data.set_browser_ext_local_path(ext_path.into());
        }
        if data.get_browser_ext_version().as_str() != ext_version.as_str() {
            data.set_browser_ext_version(ext_version.into());
        }

        let search_query = state.search.trim().to_lowercase();
        let rows: Vec<ManagedPluginItem> = if self.page == Page::Plugins {
            state
                .items
                .iter()
                .filter(|item| {
                    if active_tab == "installed" {
                        item.installed
                    } else {
                        item.in_store
                    }
                })
                .filter(|item| match state.filter.as_str() {
                    "import_plugin" => item.kind == PluginKind::ImportPlugin,
                    "browser_extension" => item.kind == PluginKind::BrowserExtension,
                    "generic" => item.kind == PluginKind::Generic,
                    _ => true,
                })
                .filter(|item| {
                    search_query.is_empty() || matches_plugin_search(item, &search_query)
                })
                .map(|item| {
                    format_plugin_item(
                        item,
                        language,
                        state.busy_plugin_id.as_deref(),
                        self.browser_extension.installed,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        data.set_managed_plugins(presentation::model(data.get_managed_plugins(), rows));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use peko_client_core::plugins::{
        GitHostKind, GitPluginTracking, GitSourceSpec, PEKO_CHROME_PLUGIN_REPO,
        PEKO_CHROME_PLUGIN_SLUG,
    };
    use peko_desktop_protocol::{Intent, UiData, models::ViewModels};
    use serde_json::json;

    fn test_app_with_managed_plugins() -> (tempfile::TempDir, App) {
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
        let store = Store::at(root.path().join("data")).unwrap();

        let src = root.path().join("nextin-fixture");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("manifest.json"),
            serde_json::to_vec(&json!({
                "api_version": 2,
                "id": "ive4.nextin",
                "name": "Nextin",
                "version": "0.2.0",
                "description": "Test v2 plugin"
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            src.join("entry.js"),
            "function resolve(ctx) { return { action: 'result', yaml: 'proxies: []\\nrules: [MATCH,DIRECT]\\n' }; }\n",
        )
        .unwrap();
        store.install_import_plugin(&src).unwrap();
        store
            .set_import_plugin_enabled("ive4.nextin", true)
            .unwrap();

        let engine = Engine::with_resources(store, resources).unwrap();
        let app = App::initial_state(Ok(engine), None);
        (root, app)
    }

    #[test]
    fn plugins_page_projects_catalog_filters_syncs_browser_ext_and_opens_import() {
        let (_root, mut app) = test_app_with_managed_plugins();
        let store = app.plugin_store().unwrap();
        let initial = store
            .list_managed_plugins_with_catalog(Language::SimplifiedChinese)
            .unwrap();
        assert_eq!(initial.len(), 2);

        app.page = Page::Plugins;
        app.browser_extension.installed = true;
        app.plugins.loaded = true;
        app.plugins.items = vec![
            ManagedPluginView {
                id: PEKO_CHROME_PLUGIN_ID.into(),
                kind: PluginKind::BrowserExtension,
                name: "Peko Browser Companion".into(),
                version: "1.0.0".into(),
                description: "Extension".into(),
                installed: true,
                builtin: true,
                install_path: Some(
                    "/tmp/peko/plugins/browser-extensions/peko.chrome-extension".into(),
                ),
                source_input: PEKO_CHROME_PLUGIN_REPO.into(),
                repo_url: Some(PEKO_CHROME_PLUGIN_REPO.into()),
                git: Some(GitPluginTracking {
                    source: GitSourceSpec {
                        host_kind: GitHostKind::GitHub,
                        repo_url: PEKO_CHROME_PLUGIN_REPO.into(),
                        repo_slug: PEKO_CHROME_PLUGIN_SLUG.into(),
                        subdir: None,
                    },
                    track: VersionTrack::Latest,
                    installed_commit: "1111111111111111111111111111111111111111".into(),
                    installed_ref: "v1.0.0".into(),
                    installed_tag: Some("v1.0.0".into()),
                    latest_commit: Some("2222222222222222222222222222222222222222".into()),
                    latest_ref: Some("v1.1.0".into()),
                    latest_tag: Some("v1.1.0".into()),
                    last_checked_at: Some(100),
                    available_branches: vec!["main".into()],
                    available_tags: vec!["v1.1.0".into(), "v1.0.0".into()],
                }),
                update_available: true,
                approved: true,
                enabled: true,
                before_activate: false,
                schemes: Vec::new(),
                allowed_hosts: Vec::new(),
                file_count: 13,
                total_bytes: 4096,
                content_sha256: "abc".into(),
                installed_at: Some(1),
                updated_at: Some(2),
                in_store: true,
                author: "Ive4".into(),
                tags: vec!["browser".into()],
                store_source: "Ive4/Clash-Plugins".into(),
                official: true,
                homepage: Some(PEKO_CHROME_PLUGIN_REPO.into()),
                catalog_version: "1.0.0".into(),
            },
            initial
                .into_iter()
                .find(|item| item.id == "ive4.nextin")
                .unwrap(),
        ];

        let data = UiData::default();
        let mut models = ViewModels::default();
        models.attach(&data);
        app.present(&data, &mut models);

        assert_eq!(data.get_plugins_installed_count(), 2);
        assert_eq!(data.get_plugins_update_count(), "1");
        assert_eq!(
            data.get_browser_ext_local_path(),
            "/tmp/peko/plugins/browser-extensions/peko.chrome-extension"
        );
        assert_eq!(data.get_browser_ext_version(), "1.0.0 (v1.0.0)");
        assert_eq!(data.get_managed_plugins().row_count(), 2);

        let chrome_row = data.get_managed_plugins().row_data(0).unwrap();
        assert!(chrome_row.update_available);
        assert!(chrome_row.bridge_ready);
        assert!(chrome_row.git_managed);
        assert_eq!(chrome_row.ref_values.row_count(), 4);

        // Filtering narrows displayed rows without touching underlying items.
        let _ = app.intent(Intent::PluginFilter, "import_plugin", "");
        app.present(&data, &mut models);
        assert_eq!(data.get_managed_plugins().row_count(), 1);
        assert_eq!(
            data.get_managed_plugins().row_data(0).unwrap().id,
            "ive4.nextin"
        );

        // Clicking "use" on an active import plugin navigates to Profiles and preselects it.
        let _ = app.intent(Intent::PluginAction, "use", "ive4.nextin");
        assert_eq!(app.page, Page::Profiles);
        assert!(app.import_open);
        assert_eq!(app.import_mode, import_plugins::ImportMode::Plugin);
        assert_eq!(app.import_plugin_form.selected_plugin_id, "ive4.nextin");
    }

    #[test]
    fn plugins_protection_gating_busy_guards_and_open_repo_validation() {
        let (_root, mut app) = test_app_with_managed_plugins();
        let store = app.plugin_store().unwrap();
        app.page = Page::Plugins;
        app.plugins.loaded = true;
        app.plugins.items = store
            .list_managed_plugins_with_catalog(Language::SimplifiedChinese)
            .unwrap();

        // Reject non-HTTPS repository URLs before spawning any external browser open task.
        let _ = app.intent(Intent::PluginAction, "open-repo", "http://example.com/repo");
        assert!(app.plugins.error.contains("HTTPS"));
        app.plugins.error.clear();
        let _ = app.intent(Intent::PluginAction, "open-repo", "file:///tmp/repo");
        assert!(app.plugins.error.contains("HTTPS"));
        app.plugins.error.clear();

        // Mutating actions track busy state and ignore non-mutating open completion.
        let _ = app.intent(Intent::PluginAction, "toggle", "ive4.nextin");
        assert!(app.plugins.busy);
        assert_eq!(app.plugins.busy_plugin_id.as_deref(), Some("ive4.nextin"));
        let _ = app.update(Message::PluginActionDone(
            false,
            Ok("已打开插件目录".into()),
        ));
        assert!(app.plugins.busy);
        assert_eq!(app.plugins.busy_plugin_id.as_deref(), Some("ive4.nextin"));
        let _ = app.update(Message::PluginActionDone(true, Ok("已禁用插件".into())));
        assert!(!app.plugins.busy);
        assert_eq!(app.plugins.busy_plugin_id, None);

        // Enable Claude protection: filtering stays allowed while mutations/use/switch are blocked.
        app.settings.claude_protection =
            Some(Arc::new(peko_client_core::protection::Protection::new(
                "fixture".into(),
                "node".into(),
                peko_client_core::protection::Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: Vec::new(),
                },
            )));

        let _ = app.intent(Intent::PluginFilter, "import_plugin", "");
        assert_eq!(app.plugins.filter, "import_plugin");

        for (action, val) in [
            ("use", "ive4.nextin"),
            ("toggle", "ive4.nextin"),
            ("remove", "ive4.nextin"),
            ("install", "chrome"),
            ("check-all", ""),
            ("update-all", ""),
        ] {
            let _ = app.intent(Intent::PluginAction, action, val);
            assert_eq!(
                app.page,
                Page::Plugins,
                "action {action} bypassed protection"
            );
            assert!(!app.plugins.busy, "action {action} mutated busy state");
            assert!(
                !app.plugins.checking,
                "action {action} mutated checking state"
            );
        }

        let _ = app.intent(
            Intent::PluginSwitchRef,
            PEKO_CHROME_PLUGIN_ID,
            "branch:main",
        );
        assert!(!app.plugins.busy);
    }

    #[test]
    fn plugins_store_tabs_search_and_protection_gating() {
        let (_root, mut app) = test_app_with_managed_plugins();
        let store = app.plugin_store().unwrap();
        let mut items = store
            .list_managed_plugins_with_store(Language::SimplifiedChinese)
            .unwrap();
        let custom_dir = tempfile::tempdir().unwrap();
        items.push(ManagedPluginView {
            id: "custom.local.tool".into(),
            kind: PluginKind::Generic,
            name: "Custom Local Utility".into(),
            version: "0.9.0".into(),
            description: "Local utility outside store".into(),
            installed: true,
            builtin: false,
            install_path: Some(custom_dir.path().display().to_string()),
            source_input: custom_dir.path().display().to_string(),
            repo_url: None,
            git: None,
            update_available: false,
            approved: true,
            enabled: true,
            before_activate: false,
            schemes: Vec::new(),
            allowed_hosts: Vec::new(),
            file_count: 1,
            total_bytes: 128,
            content_sha256: "def".into(),
            installed_at: Some(10),
            updated_at: Some(10),
            in_store: false,
            author: "Local".into(),
            tags: vec!["tool".into()],
            store_source: String::new(),
            official: false,
            homepage: None,
            catalog_version: String::new(),
        });

        app.page = Page::Plugins;
        app.plugins.loaded = true;
        app.plugins.store_loaded = true;
        app.plugins.items = items;

        let data = UiData::default();
        let mut models = ViewModels::default();
        models.attach(&data);

        // Store tab shows store catalog items (2); installed custom tool is only in Installed tab.
        app.present(&data, &mut models);
        assert_eq!(data.get_plugins_tab().as_str(), "store");
        assert_eq!(data.get_plugins_store_count(), 2);
        assert_eq!(data.get_plugins_installed_count(), 2);
        assert_eq!(data.get_managed_plugins().row_count(), 2);

        let _ = app.intent(Intent::PluginTab, "installed", "");
        app.present(&data, &mut models);
        assert_eq!(data.get_plugins_tab().as_str(), "installed");
        assert_eq!(data.get_managed_plugins().row_count(), 2);
        let ids: Vec<String> = (0..data.get_managed_plugins().row_count())
            .filter_map(|idx| {
                data.get_managed_plugins()
                    .row_data(idx)
                    .map(|row| row.id.to_string())
            })
            .collect();
        assert_eq!(ids, vec!["ive4.nextin", "custom.local.tool"]);

        // Search narrows results cleanly across name, id, author, and tags.
        let _ = app.intent(Intent::PluginSearch, "utility", "");
        app.present(&data, &mut models);
        assert_eq!(data.get_managed_plugins().row_count(), 1);
        assert_eq!(
            data.get_managed_plugins().row_data(0).unwrap().id.as_str(),
            "custom.local.tool"
        );

        let _ = app.intent(Intent::PluginSearch, "", "");
        let _ = app.intent(Intent::PluginTab, "store", "");
        app.present(&data, &mut models);
        assert_eq!(data.get_plugins_tab().as_str(), "store");

        // Claude protection allows tab/search while blocking store refresh and source edits.
        app.settings.claude_protection =
            Some(Arc::new(peko_client_core::protection::Protection::new(
                "fixture".into(),
                "node".into(),
                peko_client_core::protection::Previous {
                    mode: "rule".into(),
                    proxy_mode: ProxyMode::Off,
                    selectors: Vec::new(),
                },
            )));
        let _ = app.intent(Intent::PluginStoreRefresh, "", "");
        let _ = app.intent(Intent::PluginStoreSourceAdd, "owner/custom-store", "");
        let _ = app.intent(Intent::PluginStoreSourceRemove, "owner/custom-store", "");
        assert!(!app.plugins.store_busy);

        let _ = app.intent(Intent::PluginSearch, "nextin", "");
        app.present(&data, &mut models);
        assert_eq!(data.get_managed_plugins().row_count(), 1);
    }
}
