//! Unified Git-versioned plugin manager across import plugins, browser extensions, and Git packages.
//! Local storage keeps ONLY the active clean snapshot directory and JSON version metadata (no `.git`).

pub mod catalog;
pub mod git;
pub mod store;

pub use catalog::{
    DEFAULT_PLUGIN_STORE_REPO, DEFAULT_PLUGIN_STORE_SLUG, PLUGIN_STORE_CATALOG_FILE,
    PluginCatalogEntry, PluginStoreCatalogCache, PluginStoreMeta, PluginStoreSourcesConfig,
    default_fallback_catalog, fetch_store_catalog_from_source, is_official_store_source,
    normalize_store_source_input, parse_and_validate_catalog, refresh_plugin_store_catalog,
};
pub use git::{
    GitHostKind, GitRefEntry, GitSourceSpec, ParsedGitInput, RemoteGitRefs, ResolvedGitTarget,
    SnapshotStats, VersionTrack, classify_requested_ref, copy_clean_snapshot_dir,
    discover_remote_refs, extract_snapshot_zip, fetch_snapshot_to_dir, parse_git_source,
    parse_info_refs_pkt_lines, parse_tolerant_semver, resolve_target, short_sha,
};
pub use store::{
    BuiltinPluginSpec, DetectedPlugin, GitPluginTracking, ManagedPluginRecord, ManagedPluginView,
    PEKO_CHROME_PLUGIN_ID, PEKO_CHROME_PLUGIN_REPO, PEKO_CHROME_PLUGIN_SLUG, PluginKind,
    PluginRegistry, assert_no_git_recursive, builtin_plugins, compute_dir_stats,
    detect_plugin_package, match_builtin_by_source, resolve_builtin_alias,
};

use crate::{config::Store, network::Route};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Default)]
pub struct InstallPluginOptions {
    pub requested_ref: Option<String>,
    pub track: Option<VersionTrack>,
    pub explicit_kind: Option<PluginKind>,
    pub explicit_id: Option<String>,
    pub enable_import_plugin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginCheckReport {
    pub id: String,
    pub name: String,
    pub kind: PluginKind,
    pub track: VersionTrack,
    pub installed_commit: String,
    pub installed_ref: String,
    pub latest_commit: String,
    pub latest_ref: String,
    pub update_available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginUpdateReport {
    pub id: String,
    pub name: String,
    pub kind: PluginKind,
    pub updated: bool,
    pub previous_commit: String,
    pub previous_ref: String,
    pub current_commit: String,
    pub current_ref: String,
    pub version: String,
    pub install_path: String,
    pub approved: bool,
    pub enabled: bool,
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

enum ResolvedInstallSource {
    Git {
        source: GitSourceSpec,
        track: VersionTrack,
        track_is_final: bool,
    },
    Local(PathBuf),
}

fn resolve_install_source_and_track(
    source: &str,
    opts: &InstallPluginOptions,
) -> Result<ResolvedInstallSource> {
    let trimmed = source.trim();
    ensure!(
        !trimmed.is_empty(),
        "请输入 Git 仓库地址（如 Ive4/Peko-Chrome-Plugin）、内置别名（chrome）或本地插件目录"
    );

    let (alias_candidate, alias_ref) = match trimmed.split_once('@') {
        Some((left, right)) if !trimmed.contains("://") => (left.trim(), Some(right.trim())),
        _ => (trimmed, None),
    };
    if let Some(builtin) = resolve_builtin_alias(alias_candidate) {
        let parsed = parse_git_source(builtin.repo_url)?.context("内置插件仓库配置无效")?;
        let req_ref = opts.requested_ref.as_deref().or(alias_ref);
        let (track, needs_classify) = if let Some(track) = &opts.track {
            (track.clone(), false)
        } else if let Some(req_ref) = req_ref.filter(|r| !r.is_empty()) {
            (
                VersionTrack::Branch {
                    name: req_ref.to_owned(),
                },
                true,
            )
        } else {
            (VersionTrack::Latest, false)
        };
        return Ok(ResolvedInstallSource::Git {
            source: parsed.source,
            track,
            track_is_final: !needs_classify,
        });
    }

    if let Some(parsed) = parse_git_source(trimmed)? {
        let track = if let Some(track) = &opts.track {
            track.clone()
        } else if let Some(req_ref) = opts
            .requested_ref
            .as_deref()
            .or(parsed.requested_ref.as_deref())
        {
            // Defer branch vs tag classification until remote refs are fetched.
            VersionTrack::Branch {
                name: req_ref.to_owned(),
            }
        } else {
            VersionTrack::Latest
        };
        let needs_classify = opts.track.is_none()
            && (opts.requested_ref.is_some() || parsed.requested_ref.is_some());
        return Ok(ResolvedInstallSource::Git {
            source: parsed.source,
            track,
            track_is_final: !needs_classify,
        });
    }

    Ok(ResolvedInstallSource::Local(PathBuf::from(trimmed)))
}

/// Install a plugin (ImportPlugin, BrowserExtension, or Generic) from a Git source, built-in alias,
/// or local directory. Local storage retains only clean snapshot files and version metadata (no `.git`).
pub async fn install_plugin_from_source(
    store: &Store,
    source: &str,
    opts: InstallPluginOptions,
    routes: &[Route],
) -> Result<ManagedPluginView> {
    let mut resolved_source = source.trim().to_owned();
    let mut effective_opts = opts;
    if resolve_builtin_alias(&resolved_source).is_none()
        && !resolved_source.contains("://")
        && !std::path::Path::new(&resolved_source).exists()
        && !resolved_source.contains('/')
        && !resolved_source.contains('\\')
        && let Ok(catalog) = store.load_plugin_store_catalog()
        && let Some(entry) = catalog
            .entries
            .into_iter()
            .find(|item| item.id.eq_ignore_ascii_case(&resolved_source))
    {
        resolved_source = entry.source_spec;
        if effective_opts.explicit_kind.is_none() {
            effective_opts.explicit_kind = Some(entry.kind);
        }
        if effective_opts.explicit_id.is_none() {
            effective_opts.explicit_id = Some(entry.id);
        }
    }

    let local_dir = match resolve_install_source_and_track(&resolved_source, &effective_opts)? {
        ResolvedInstallSource::Git {
            source: git_source,
            track: initial_track,
            track_is_final,
        } => {
            let refs = discover_remote_refs(&git_source, routes).await?;
            let track = if track_is_final {
                initial_track
            } else {
                let requested = effective_opts
                    .requested_ref
                    .as_deref()
                    .or(match &initial_track {
                        VersionTrack::Branch { name } => Some(name.as_str()),
                        _ => None,
                    })
                    .unwrap_or_default();
                classify_requested_ref(&refs, requested)?
            };
            return install_from_git_spec(
                store,
                &git_source,
                &refs,
                &track,
                resolved_source.trim(),
                effective_opts.explicit_kind,
                effective_opts.explicit_id.as_deref(),
                effective_opts.enable_import_plugin,
                false,
                routes,
            )
            .await;
        }
        ResolvedInstallSource::Local(local_dir) => local_dir,
    };
    let canonical = local_dir
        .canonicalize()
        .with_context(|| format!("找不到本地插件目录：{}", local_dir.display()))?;
    let temp = tempfile::tempdir().context("无法创建插件临时暂存目录")?;
    let stats = copy_clean_snapshot_dir(&canonical, temp.path())?;
    let detected = detect_plugin_package(
        temp.path(),
        None,
        effective_opts.explicit_kind,
        effective_opts.explicit_id.as_deref(),
        None,
    )?;

    let installed_dir =
        store.replace_plugin_dir_clean(detected.kind, &detected.id, temp.path(), false)?;
    if detected.kind == PluginKind::ImportPlugin && effective_opts.enable_import_plugin {
        store.set_import_plugin_enabled(&detected.id, true)?;
    }

    let now = now_unix();
    let mut registry = store.load_plugin_registry()?;
    let installed_at = registry
        .plugins
        .get(&detected.id)
        .map_or(now, |old| old.installed_at);
    let record = ManagedPluginRecord {
        id: detected.id.clone(),
        kind: detected.kind,
        name: detected.name,
        version: detected.version,
        description: detected.description,
        install_rel_dir: store.install_rel_dir_for(detected.kind, &detected.id)?,
        source_input: canonical.to_string_lossy().into_owned(),
        local_source_path: Some(canonical.to_string_lossy().into_owned()),
        git: None,
        content_sha256: stats.content_sha256,
        file_count: stats.file_count,
        total_bytes: stats.total_bytes,
        installed_at,
        updated_at: now,
    };
    registry.plugins.insert(detected.id.clone(), record);
    store.save_plugin_registry(&registry)?;
    let _ = installed_dir;
    store.load_managed_plugin(&detected.id)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn install_from_git_spec(
    store: &Store,
    git_source: &GitSourceSpec,
    refs: &RemoteGitRefs,
    track: &VersionTrack,
    source_input: &str,
    explicit_kind: Option<PluginKind>,
    explicit_id: Option<&str>,
    enable_import_plugin: bool,
    preserve_import_approval: bool,
    routes: &[Route],
) -> Result<ManagedPluginView> {
    let target = resolve_target(refs, track)?;
    let temp = tempfile::tempdir().context("无法创建插件快照暂存目录")?;
    let stats = fetch_snapshot_to_dir(git_source, &target, temp.path(), routes).await?;
    let fallback_version = target
        .tag
        .as_deref()
        .unwrap_or_else(|| short_sha(&target.commit_sha));
    let detected = detect_plugin_package(
        temp.path(),
        Some(git_source),
        explicit_kind,
        explicit_id,
        Some(fallback_version),
    )?;

    store.replace_plugin_dir_clean(
        detected.kind,
        &detected.id,
        temp.path(),
        preserve_import_approval,
    )?;
    if detected.kind == PluginKind::ImportPlugin && enable_import_plugin {
        store.set_import_plugin_enabled(&detected.id, true)?;
    }

    let now = now_unix();
    let mut registry = store.load_plugin_registry()?;
    let installed_at = registry
        .plugins
        .get(&detected.id)
        .map_or(now, |old| old.installed_at);

    let tracking = GitPluginTracking {
        source: git_source.clone(),
        track: track.clone(),
        installed_commit: target.commit_sha.clone(),
        installed_ref: target.ref_display.clone(),
        installed_tag: target.tag.clone(),
        latest_commit: Some(target.commit_sha.clone()),
        latest_ref: Some(target.ref_display.clone()),
        latest_tag: target.tag.clone(),
        last_checked_at: Some(now),
        available_branches: refs.branches.iter().map(|b| b.name.clone()).collect(),
        available_tags: refs.tags.iter().map(|t| t.name.clone()).collect(),
    };

    let record = ManagedPluginRecord {
        id: detected.id.clone(),
        kind: detected.kind,
        name: detected.name,
        version: detected.version,
        description: detected.description,
        install_rel_dir: store.install_rel_dir_for(detected.kind, &detected.id)?,
        source_input: source_input.to_owned(),
        local_source_path: None,
        git: Some(tracking),
        content_sha256: stats.content_sha256,
        file_count: stats.file_count,
        total_bytes: stats.total_bytes,
        installed_at,
        updated_at: now,
    };
    registry.plugins.insert(detected.id.clone(), record);
    store.save_plugin_registry(&registry)?;
    store.load_managed_plugin(&detected.id)
}

pub async fn list_plugin_remote_refs(
    store: &Store,
    plugin_id: &str,
    routes: &[Route],
) -> Result<RemoteGitRefs> {
    let mut registry = store.load_plugin_registry()?;
    let record = registry
        .plugins
        .get_mut(plugin_id)
        .with_context(|| format!("未找到插件的 Git 来源记录：{plugin_id}"))?;
    let git = record
        .git
        .as_mut()
        .context("该插件通过本地目录安装，不包含 Git 版本追踪信息")?;
    let refs = discover_remote_refs(&git.source, routes).await?;
    git.available_branches = refs.branches.iter().map(|b| b.name.clone()).collect();
    git.available_tags = refs.tags.iter().map(|t| t.name.clone()).collect();
    git.last_checked_at = Some(now_unix());
    store.save_plugin_registry(&registry)?;
    Ok(refs)
}

pub async fn check_plugin_update(
    store: &Store,
    plugin_id: &str,
    routes: &[Route],
) -> Result<PluginCheckReport> {
    let mut registry = store.load_plugin_registry()?;
    let record = registry
        .plugins
        .get_mut(plugin_id)
        .with_context(|| format!("未安装或无 Git 追踪记录的插件：{plugin_id}"))?;
    let git = record
        .git
        .as_mut()
        .with_context(|| format!("插件 {plugin_id} 为本地安装，不支持 Git 远程检查更新"))?;
    let refs = discover_remote_refs(&git.source, routes).await?;
    let target = resolve_target(&refs, &git.track)?;
    let now = now_unix();
    git.latest_commit = Some(target.commit_sha.clone());
    git.latest_ref = Some(target.ref_display.clone());
    git.latest_tag = target.tag.clone();
    git.last_checked_at = Some(now);
    git.available_branches = refs.branches.iter().map(|b| b.name.clone()).collect();
    git.available_tags = refs.tags.iter().map(|t| t.name.clone()).collect();

    let report = PluginCheckReport {
        id: record.id.clone(),
        name: record.name.clone(),
        kind: record.kind,
        track: git.track.clone(),
        installed_commit: git.installed_commit.clone(),
        installed_ref: git.installed_ref.clone(),
        latest_commit: target.commit_sha.clone(),
        latest_ref: target.ref_display.clone(),
        update_available: target.commit_sha != git.installed_commit,
    };
    store.save_plugin_registry(&registry)?;
    Ok(report)
}

pub async fn check_all_plugin_updates(
    store: &Store,
    routes: &[Route],
) -> Result<Vec<PluginCheckReport>> {
    let ids: Vec<String> = store
        .load_plugin_registry()?
        .plugins
        .into_iter()
        .filter(|(_, record)| record.git.is_some())
        .map(|(id, _)| id)
        .collect();
    let mut reports = Vec::with_capacity(ids.len());
    for id in ids {
        reports.push(check_plugin_update(store, &id, routes).await?);
    }
    Ok(reports)
}

pub async fn update_plugin(
    store: &Store,
    plugin_id: &str,
    force: bool,
    auto_reapprove_if_active: bool,
    routes: &[Route],
) -> Result<PluginUpdateReport> {
    let registry = store.load_plugin_registry()?;
    let record = registry
        .plugins
        .get(plugin_id)
        .cloned()
        .with_context(|| format!("未安装或无 Git 追踪记录的插件：{plugin_id}"))?;
    let git = record
        .git
        .clone()
        .with_context(|| format!("插件 {plugin_id} 为本地安装，不支持 Git 更新"))?;

    let refs = discover_remote_refs(&git.source, routes).await?;
    let target = resolve_target(&refs, &git.track)?;
    let previous_commit = git.installed_commit.clone();
    let previous_ref = git.installed_ref.clone();

    if !force && target.commit_sha == previous_commit {
        let mut updated_reg = store.load_plugin_registry()?;
        if let Some(entry) = updated_reg.plugins.get_mut(plugin_id)
            && let Some(tracking) = entry.git.as_mut()
        {
            tracking.latest_commit = Some(target.commit_sha.clone());
            tracking.latest_ref = Some(target.ref_display.clone());
            tracking.latest_tag = target.tag.clone();
            tracking.last_checked_at = Some(now_unix());
            tracking.available_branches = refs.branches.iter().map(|b| b.name.clone()).collect();
            tracking.available_tags = refs.tags.iter().map(|t| t.name.clone()).collect();
        }
        store.save_plugin_registry(&updated_reg)?;
        let current = store.load_managed_plugin(plugin_id)?;
        return Ok(PluginUpdateReport {
            id: current.id,
            name: current.name,
            kind: current.kind,
            updated: false,
            previous_commit,
            previous_ref,
            current_commit: target.commit_sha,
            current_ref: target.ref_display,
            version: current.version,
            install_path: current.install_path.unwrap_or_default(),
            approved: current.approved,
            enabled: current.enabled,
        });
    }

    let updated = install_from_git_spec(
        store,
        &git.source,
        &refs,
        &git.track,
        &record.source_input,
        Some(record.kind),
        Some(&record.id),
        false,
        auto_reapprove_if_active,
        routes,
    )
    .await?;

    let current_git = updated.git.as_ref();
    Ok(PluginUpdateReport {
        id: updated.id,
        name: updated.name,
        kind: updated.kind,
        updated: true,
        previous_commit,
        previous_ref,
        current_commit: current_git
            .map(|g| g.installed_commit.clone())
            .unwrap_or_default(),
        current_ref: current_git
            .map(|g| g.installed_ref.clone())
            .unwrap_or_default(),
        version: updated.version,
        install_path: updated.install_path.unwrap_or_default(),
        approved: updated.approved,
        enabled: updated.enabled,
    })
}

pub async fn update_all_plugins(
    store: &Store,
    force: bool,
    auto_reapprove_if_active: bool,
    routes: &[Route],
) -> Result<Vec<PluginUpdateReport>> {
    let ids: Vec<String> = store
        .load_plugin_registry()?
        .plugins
        .into_iter()
        .filter(|(_, record)| record.git.is_some())
        .map(|(id, _)| id)
        .collect();
    let mut reports = Vec::with_capacity(ids.len());
    for id in ids {
        reports.push(update_plugin(store, &id, force, auto_reapprove_if_active, routes).await?);
    }
    Ok(reports)
}

pub async fn switch_plugin_ref(
    store: &Store,
    plugin_id: &str,
    track: VersionTrack,
    auto_reapprove_if_active: bool,
    routes: &[Route],
) -> Result<ManagedPluginView> {
    let registry = store.load_plugin_registry()?;
    let record = registry
        .plugins
        .get(plugin_id)
        .cloned()
        .with_context(|| format!("未安装或无 Git 追踪记录的插件：{plugin_id}"))?;
    let git = record
        .git
        .clone()
        .with_context(|| format!("插件 {plugin_id} 为本地安装，不支持切换 Git 版本"))?;

    let refs = discover_remote_refs(&git.source, routes).await?;
    install_from_git_spec(
        store,
        &git.source,
        &refs,
        &track,
        &record.source_input,
        Some(record.kind),
        Some(&record.id),
        false,
        auto_reapprove_if_active,
        routes,
    )
    .await
}

pub fn managed_plugin_dir(store: &Store, plugin_id: &str) -> Result<PathBuf> {
    let view = store.load_managed_plugin(plugin_id)?;
    let path = view
        .install_path
        .map(PathBuf::from)
        .with_context(|| format!("插件 {plugin_id} 尚未安装到本地"))?;
    ensure!(path.is_dir(), "插件本地目录不存在：{}", path.display());
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        collections::HashMap,
        fs,
        io::{Cursor, Write},
        sync::{Arc, Mutex},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use zip::{ZipWriter, write::SimpleFileOptions};

    #[derive(Clone, Default)]
    struct MockGitRepoState {
        default_branch: String,
        branches: Vec<(String, String)>,
        tags: Vec<(String, String)>,
        archives: HashMap<String, Vec<u8>>,
    }

    fn pkt_line(payload: &str) -> Vec<u8> {
        let len = payload.len() + 4;
        let mut out = format!("{len:04x}").into_bytes();
        out.extend_from_slice(payload.as_bytes());
        out
    }

    fn build_zip(prefix: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            // Deliberately embed `.git/` inside the upstream zip to verify local stripping.
            zip.start_file(format!("{prefix}/.git/HEAD"), opts).unwrap();
            zip.write_all(b"ref: refs/heads/main\n").unwrap();
            for (name, bytes) in files {
                zip.start_file(format!("{prefix}/{name}"), opts).unwrap();
                zip.write_all(bytes).unwrap();
            }
            zip.finish().unwrap();
        }
        cursor.into_inner()
    }

    async fn start_mock_git_server(
        state: Arc<Mutex<MockGitRepoState>>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/");

                    let (status, content_type, body) = if path.contains("/info/refs") {
                        let guard = state.lock().unwrap();
                        let mut out = Vec::new();
                        out.extend(pkt_line("# service=git-upload-pack\n"));
                        out.extend(b"0000");
                        let head_sha = guard
                            .branches
                            .iter()
                            .find(|(b, _)| b == &guard.default_branch)
                            .map(|(_, sha)| sha.as_str())
                            .unwrap_or("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
                        out.extend(pkt_line(&format!(
                            "{head_sha} HEAD\0symref=HEAD:refs/heads/{}\n",
                            guard.default_branch
                        )));
                        for (branch, sha) in &guard.branches {
                            out.extend(pkt_line(&format!("{sha} refs/heads/{branch}\n")));
                        }
                        for (tag, sha) in &guard.tags {
                            out.extend(pkt_line(&format!("{sha} refs/tags/{tag}\n")));
                        }
                        out.extend(b"0000");
                        ("200 OK", "application/x-git-upload-pack-advertisement", out)
                    } else if let Some(rest) = path.rsplit("/archive/").next()
                        && let Some(key) = rest.strip_suffix(".zip")
                    {
                        let guard = state.lock().unwrap();
                        if let Some(bytes) = guard.archives.get(key) {
                            ("200 OK", "application/zip", bytes.clone())
                        } else {
                            ("404 Not Found", "text/plain", b"not found".to_vec())
                        }
                    } else {
                        ("404 Not Found", "text/plain", b"not found".to_vec())
                    };

                    let header = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                });
            }
        });
        (port, handle)
    }

    #[tokio::test]
    async fn end_to_end_chrome_extension_update_and_branch_switch_keeps_no_git() {
        let sha_v10 = "1000000000000000000000000000000000000001".to_owned();
        let sha_v11 = "2000000000000000000000000000000000000002".to_owned();
        let sha_dev = "3000000000000000000000000000000000000003".to_owned();

        let state = Arc::new(Mutex::new(MockGitRepoState {
            default_branch: "main".into(),
            branches: vec![("main".into(), sha_v10.clone()), ("dev".into(), sha_dev.clone())],
            tags: vec![("v1.0.0".into(), sha_v10.clone())],
            archives: HashMap::from([
                (
                    sha_v10.clone(),
                    build_zip(
                        "Peko-Chrome-Plugin-1.0.0",
                        &[
                            (
                                "manifest.json",
                                br#"{"manifest_version":3,"name":"__MSG_extName__","version":"1.0.0","description":"__MSG_extDesc__"}"#,
                            ),
                            (
                                "_locales/zh_CN/messages.json",
                                r#"{"extName":{"message":"Peko 浏览器伴侣"},"extDesc":{"message":"测试版"}}"#.as_bytes(),
                            ),
                            ("legacy_only.js", b"console.log('old');"),
                        ],
                    ),
                ),
                (
                    sha_v11.clone(),
                    build_zip(
                        "Peko-Chrome-Plugin-1.1.0",
                        &[
                            (
                                "manifest.json",
                                r#"{"manifest_version":3,"name":"Peko 浏览器伴侣","version":"1.1.0","description":"新版本"}"#.as_bytes(),
                            ),
                            ("popup/popup.js", b"console.log('v1.1.0');"),
                        ],
                    ),
                ),
                (
                    sha_dev.clone(),
                    build_zip(
                        "Peko-Chrome-Plugin-dev",
                        &[
                            (
                                "manifest.json",
                                r#"{"manifest_version":3,"name":"Peko 浏览器伴侣 (Dev)","version":"1.2.0-dev","description":"Dev branch"}"#.as_bytes(),
                            ),
                            ("dev_flag.txt", b"dev"),
                        ],
                    ),
                ),
            ]),
        }));
        let (port, server) = start_mock_git_server(state.clone()).await;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("data")).unwrap();

        let source = super::git::test_http_source(
            GitHostKind::GitHub,
            &format!("http://127.0.0.1:{port}/Ive4/Peko-Chrome-Plugin"),
            "Ive4/Peko-Chrome-Plugin",
            None,
        );
        let refs = discover_remote_refs(&source, &[]).await.unwrap();
        let installed = install_from_git_spec(
            &store,
            &source,
            &refs,
            &VersionTrack::Latest,
            "Ive4/Peko-Chrome-Plugin",
            None,
            None,
            false,
            false,
            &[],
        )
        .await
        .unwrap();

        assert_eq!(installed.id, PEKO_CHROME_PLUGIN_ID);
        assert_eq!(installed.kind, PluginKind::BrowserExtension);
        assert_eq!(installed.name, "Peko 浏览器伴侣");
        assert_eq!(installed.version, "1.0.0");
        assert!(!installed.update_available);
        let install_path = PathBuf::from(installed.install_path.as_ref().unwrap());
        assert!(install_path.join("manifest.json").is_file());
        assert!(install_path.join("legacy_only.js").is_file());
        assert!(!install_path.join(".git").exists());

        // Simulate upstream pushing v1.1.0 tag.
        {
            let mut guard = state.lock().unwrap();
            guard.tags.push(("v1.1.0".into(), sha_v11.clone()));
        }

        let check = check_plugin_update(&store, PEKO_CHROME_PLUGIN_ID, &[])
            .await
            .unwrap();
        assert!(check.update_available);
        assert_eq!(check.installed_ref, "v1.0.0");
        assert_eq!(check.latest_ref, "v1.1.0");
        assert_eq!(check.latest_commit, sha_v11);

        let update = update_plugin(&store, PEKO_CHROME_PLUGIN_ID, false, false, &[])
            .await
            .unwrap();
        assert!(update.updated);
        assert_eq!(update.current_ref, "v1.1.0");
        assert_eq!(update.version, "1.1.0");
        assert_eq!(PathBuf::from(&update.install_path), install_path);
        assert!(install_path.join("popup/popup.js").is_file());
        // Removed files from v1.0.0 are pruned cleanly; still zero .git!
        assert!(!install_path.join("legacy_only.js").exists());
        assert!(!install_path.join(".git").exists());

        // Switch to `dev` branch and verify clean replacement without `.git`.
        let switched = switch_plugin_ref(
            &store,
            PEKO_CHROME_PLUGIN_ID,
            VersionTrack::Branch { name: "dev".into() },
            false,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(switched.version, "1.2.0-dev");
        assert!(install_path.join("dev_flag.txt").is_file());
        assert!(!install_path.join("popup/popup.js").exists());
        assert!(!install_path.join(".git").exists());

        // Switch back to tag `v1.0.0`.
        let rolled_back = switch_plugin_ref(
            &store,
            PEKO_CHROME_PLUGIN_ID,
            VersionTrack::Tag {
                name: "v1.0.0".into(),
            },
            false,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(rolled_back.version, "1.0.0");
        assert!(install_path.join("legacy_only.js").is_file());
        assert!(!install_path.join("dev_flag.txt").exists());
        assert!(!install_path.join(".git").exists());

        server.abort();
    }

    #[tokio::test]
    async fn import_plugin_and_generic_plugin_lifecycle_through_git_snapshots() {
        let sha_1 = "aaaa111111111111111111111111111111111111".to_owned();
        let sha_2 = "bbbb222222222222222222222222222222222222".to_owned();
        let manifest_v1 = serde_json::to_vec(&json!({
            "api_version": 2,
            "id": "demo.git-importer",
            "name": "Git Importer",
            "version": "1.0.0"
        }))
        .unwrap();
        let manifest_v2 = serde_json::to_vec(&json!({
            "api_version": 2,
            "id": "demo.git-importer",
            "name": "Git Importer",
            "version": "2.0.0"
        }))
        .unwrap();
        let entry_js = b"function resolve(ctx) { return { action: 'error', message: 'ok' }; }";

        let state = Arc::new(Mutex::new(MockGitRepoState {
            default_branch: "main".into(),
            branches: vec![("main".into(), sha_1.clone())],
            tags: Vec::new(),
            archives: HashMap::from([
                (
                    sha_1.clone(),
                    build_zip(
                        "importer-main",
                        &[("manifest.json", &manifest_v1), ("entry.js", entry_js)],
                    ),
                ),
                (
                    sha_2.clone(),
                    build_zip(
                        "importer-main",
                        &[("manifest.json", &manifest_v2), ("entry.js", entry_js)],
                    ),
                ),
            ]),
        }));
        let (port, server) = start_mock_git_server(state.clone()).await;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("data")).unwrap();

        let source = super::git::test_http_source(
            GitHostKind::Gitea,
            &format!("http://127.0.0.1:{port}/demo/importer"),
            "demo/importer",
            None,
        );
        let refs = discover_remote_refs(&source, &[]).await.unwrap();
        let installed = install_from_git_spec(
            &store,
            &source,
            &refs,
            &VersionTrack::Latest,
            "https://codeberg.org/demo/importer",
            None,
            None,
            true,
            false,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(installed.kind, PluginKind::ImportPlugin);
        assert!(installed.approved);
        assert!(installed.enabled);
        assert_eq!(installed.version, "1.0.0");

        // Legacy import_plugins API loads the exact same plugin seamlessly.
        let legacy_loaded = store.load_import_plugin("demo.git-importer").unwrap();
        assert!(legacy_loaded.is_active());

        // Advance `main` branch commit and update while preserving approval when requested.
        {
            let mut guard = state.lock().unwrap();
            guard.branches = vec![("main".into(), sha_2.clone())];
        }
        let report = update_plugin(&store, "demo.git-importer", false, true, &[])
            .await
            .unwrap();
        assert!(report.updated);
        assert_eq!(report.version, "2.0.0");
        assert!(report.approved);
        assert!(report.enabled);
        assert!(!PathBuf::from(&report.install_path).join(".git").exists());

        store.remove_managed_plugin("demo.git-importer").unwrap();
        assert!(store.load_import_plugin("demo.git-importer").is_err());

        // Generic plugin local install strips `.git` and removes cleanly.
        let generic_src = dir.path().join("my-generic-src");
        fs::create_dir_all(generic_src.join(".git")).unwrap();
        fs::write(generic_src.join(".git/config"), b"[core]\n").unwrap();
        fs::write(
            generic_src.join("peko-plugin.json"),
            br#"{"id":"custom.tool","name":"Custom Tool","version":"0.1.0","description":"Helper"}"#,
        )
        .unwrap();
        fs::write(generic_src.join("README.md"), b"hello").unwrap();

        let generic = install_plugin_from_source(
            &store,
            generic_src.to_str().unwrap(),
            InstallPluginOptions::default(),
            &[],
        )
        .await
        .unwrap();
        assert_eq!(generic.id, "custom.tool");
        assert_eq!(generic.kind, PluginKind::Generic);
        let generic_dir = PathBuf::from(generic.install_path.unwrap());
        assert!(generic_dir.join("README.md").is_file());
        assert!(!generic_dir.join(".git").exists());

        server.abort();
    }

    #[test]
    fn builtin_alias_resolution_honors_requested_ref() {
        let ResolvedInstallSource::Git {
            source,
            track,
            track_is_final,
        } = resolve_install_source_and_track(
            "chrome",
            &InstallPluginOptions {
                requested_ref: Some("v1.2.3".into()),
                ..Default::default()
            },
        )
        .unwrap()
        else {
            panic!("expected git source for builtin alias");
        };
        assert_eq!(source.repo_slug, PEKO_CHROME_PLUGIN_SLUG);
        assert_eq!(
            track,
            VersionTrack::Branch {
                name: "v1.2.3".into()
            }
        );
        assert!(!track_is_final);

        let ResolvedInstallSource::Git {
            track: track2,
            track_is_final: track_is_final2,
            ..
        } = resolve_install_source_and_track("chrome@v2.0.0", &InstallPluginOptions::default())
            .unwrap()
        else {
            panic!("expected git source for chrome@v2.0.0");
        };
        assert_eq!(
            track2,
            VersionTrack::Branch {
                name: "v2.0.0".into()
            }
        );
        assert!(!track_is_final2);
    }

    #[tokio::test]
    async fn plugin_store_catalog_lists_and_installs_by_catalog_id() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let store = Store::at(data_dir).unwrap();

        let local_plugin = dir.path().join("sample-tool");
        fs::create_dir_all(&local_plugin).unwrap();
        fs::write(
            local_plugin.join("peko-plugin.json"),
            br#"{"id":"sample.tool","name":"Sample Tool","version":"0.4.0","description":"Demo tool"}"#,
        )
        .unwrap();

        let cache = PluginStoreCatalogCache {
            version: 1,
            updated_at: Some(12345),
            sources: vec![DEFAULT_PLUGIN_STORE_SLUG.to_owned()],
            entries: vec![PluginCatalogEntry {
                id: "sample.tool".to_owned(),
                kind: PluginKind::Generic,
                name: "示例工具".to_owned(),
                name_en: "Sample Tool".to_owned(),
                description: "测试商店条目".to_owned(),
                description_en: "Sample store entry".to_owned(),
                author: "Ive4".to_owned(),
                version: "0.4.0".to_owned(),
                tags: vec!["tool".to_owned()],
                repo: None,
                subdir: Some("sample-tool".to_owned()),
                git_ref: None,
                homepage: Some("https://github.com/Ive4/Clash-Plugins".to_owned()),
                official: true,
                source_spec: local_plugin.to_string_lossy().into_owned(),
                store_source: DEFAULT_PLUGIN_STORE_SLUG.to_owned(),
            }],
            warnings: Vec::new(),
        };
        store.save_plugin_store_catalog(&cache).unwrap();

        let listed = store
            .list_managed_plugins_with_store(crate::config::Language::SimplifiedChinese)
            .unwrap();
        let store_item = listed.iter().find(|p| p.id == "sample.tool").unwrap();
        assert!(!store_item.installed);
        assert!(store_item.in_store);
        assert!(store_item.official);
        assert_eq!(store_item.author, "Ive4");

        let installed =
            install_plugin_from_source(&store, "sample.tool", InstallPluginOptions::default(), &[])
                .await
                .unwrap();
        assert_eq!(installed.id, "sample.tool");
        assert!(installed.installed);

        let after_list = store
            .list_managed_plugins_with_store(crate::config::Language::English)
            .unwrap();
        let installed_view = after_list.iter().find(|p| p.id == "sample.tool").unwrap();
        assert!(installed_view.installed);
        assert!(installed_view.in_store);
        assert!(installed_view.official);
        assert_eq!(installed_view.catalog_version, "0.4.0");
    }
}
