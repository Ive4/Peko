//! Git Smart HTTP ref discovery and archive-only snapshot retrieval (no local `.git` history).

use crate::{
    file_hash,
    import_plugins::manifest::is_blocked_local_host,
    network::{Route, request_error},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read},
    path::Path,
    time::Duration,
};
use zip::{CompressionMethod, ZipArchive};

pub const MAX_INFO_REFS_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_EXTRACTED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_EXTRACTED_FILES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitHostKind {
    GitHub,
    GitLab,
    Gitea,
    Generic,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitSourceSpec {
    pub host_kind: GitHostKind,
    pub repo_url: String,
    pub repo_slug: String,
    #[serde(default)]
    pub subdir: Option<String>,
}

impl GitSourceSpec {
    pub fn repo_display_url(&self) -> &str {
        self.repo_url.strip_suffix(".git").unwrap_or(&self.repo_url)
    }

    pub fn display_source(&self, git_ref: Option<&str>) -> String {
        let mut out = if self.host_kind == GitHostKind::GitHub {
            self.repo_slug.clone()
        } else {
            self.repo_display_url().to_owned()
        };
        if let Some(subdir) = &self.subdir {
            out.push('/');
            out.push_str(subdir);
        }
        if let Some(git_ref) = git_ref.filter(|r| !r.is_empty()) {
            out.push('@');
            out.push_str(git_ref);
        }
        out
    }

    pub fn info_refs_url(&self) -> String {
        if self.repo_url.ends_with(".git") {
            format!("{}/info/refs?service=git-upload-pack", self.repo_url)
        } else {
            format!("{}.git/info/refs?service=git-upload-pack", self.repo_url)
        }
    }

    pub fn raw_file_url(&self, git_ref: &str, rel_path: &str) -> Option<String> {
        let trimmed_ref = git_ref.trim();
        let trimmed_path = rel_path.trim();
        if !valid_git_ref(trimmed_ref)
            || trimmed_path.is_empty()
            || trimmed_path.starts_with('/')
            || trimmed_path.ends_with('/')
            || trimmed_path.contains('\\')
            || trimmed_path.contains('\0')
            || trimmed_path
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return None;
        }
        let base = self.repo_display_url();
        #[cfg(test)]
        if base.starts_with("http://") {
            return Some(format!("{base}/raw/{trimmed_ref}/{trimmed_path}"));
        }
        match self.host_kind {
            GitHostKind::GitHub => Some(format!(
                "https://raw.githubusercontent.com/{}/{trimmed_ref}/{trimmed_path}",
                self.repo_slug
            )),
            GitHostKind::GitLab => Some(format!("{base}/-/raw/{trimmed_ref}/{trimmed_path}")),
            GitHostKind::Gitea => {
                if base.starts_with("https://gitee.com/") {
                    Some(format!("{base}/raw/{trimmed_ref}/{trimmed_path}"))
                } else {
                    Some(format!("{base}/raw/branch/{trimmed_ref}/{trimmed_path}"))
                }
            }
            GitHostKind::Generic => None,
        }
    }

    fn archive_candidates(&self, target: &ResolvedGitTarget) -> Vec<String> {
        let base = self.repo_display_url();
        #[cfg(test)]
        if base.starts_with("http://") {
            let mut candidates = vec![format!("{base}/archive/{}.zip", target.commit_sha)];
            if target.archive_ref != target.commit_sha {
                candidates.push(format!("{base}/archive/{}.zip", target.archive_ref));
            }
            return candidates;
        }

        let mut candidates = Vec::new();
        match self.host_kind {
            GitHostKind::GitHub => {
                candidates.push(format!(
                    "https://codeload.github.com/{}/zip/{}",
                    self.repo_slug, target.commit_sha
                ));
                if let Some(tag) = &target.tag {
                    candidates.push(format!(
                        "https://codeload.github.com/{}/zip/refs/tags/{tag}",
                        self.repo_slug
                    ));
                }
                if let Some(branch) = &target.branch {
                    candidates.push(format!(
                        "https://codeload.github.com/{}/zip/refs/heads/{branch}",
                        self.repo_slug
                    ));
                }
            }
            GitHostKind::GitLab => {
                let repo_name = self
                    .repo_slug
                    .rsplit('/')
                    .next()
                    .unwrap_or("plugin")
                    .to_owned();
                candidates.push(format!(
                    "{base}/-/archive/{}/{repo_name}-{}.zip",
                    target.commit_sha, target.commit_sha
                ));
                if target.archive_ref != target.commit_sha {
                    candidates.push(format!(
                        "{base}/-/archive/{}/{repo_name}-{}.zip",
                        target.archive_ref, target.archive_ref
                    ));
                }
            }
            GitHostKind::Gitea | GitHostKind::Generic => {
                candidates.push(format!("{base}/archive/{}.zip", target.commit_sha));
                if target.archive_ref != target.commit_sha {
                    candidates.push(format!("{base}/archive/{}.zip", target.archive_ref));
                }
            }
        }
        candidates
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VersionTrack {
    #[default]
    Latest,
    Branch {
        name: String,
    },
    Tag {
        name: String,
    },
    Commit {
        sha: String,
    },
}

impl VersionTrack {
    pub fn display_label(&self) -> String {
        match self {
            Self::Latest => "latest".to_owned(),
            Self::Branch { name } => format!("branch:{name}"),
            Self::Tag { name } => format!("tag:{name}"),
            Self::Commit { sha } => format!("commit:{}", short_sha(sha)),
        }
    }

    pub fn selection_key(&self) -> String {
        match self {
            Self::Latest => "latest".to_owned(),
            Self::Branch { name } => format!("branch:{name}"),
            Self::Tag { name } => format!("tag:{name}"),
            Self::Commit { sha } => format!("commit:{sha}"),
        }
    }

    pub fn parse_selection_key(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed == "latest" {
            return Ok(Self::Latest);
        }
        if let Some(name) = trimmed.strip_prefix("branch:") {
            ensure!(valid_git_ref(name), "Git 分支名称无效：{name}");
            return Ok(Self::Branch {
                name: name.to_owned(),
            });
        }
        if let Some(name) = trimmed.strip_prefix("tag:") {
            ensure!(valid_git_ref(name), "Git 标签名称无效：{name}");
            return Ok(Self::Tag {
                name: name.to_owned(),
            });
        }
        if let Some(sha) = trimmed.strip_prefix("commit:") {
            ensure!(valid_commit_sha(sha), "Git 提交哈希无效：{sha}");
            return Ok(Self::Commit {
                sha: sha.to_ascii_lowercase(),
            });
        }
        bail!("不支持的 Git 版本追踪格式：{trimmed}")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedGitInput {
    pub source: GitSourceSpec,
    pub requested_ref: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitRefEntry {
    pub name: String,
    pub commit_sha: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteGitRefs {
    pub default_branch: Option<String>,
    pub head_commit: Option<String>,
    pub branches: Vec<GitRefEntry>,
    pub tags: Vec<GitRefEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedGitTarget {
    pub ref_display: String,
    pub commit_sha: String,
    pub tag: Option<String>,
    pub branch: Option<String>,
    pub archive_ref: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotStats {
    pub file_count: usize,
    pub total_bytes: u64,
    pub content_sha256: String,
}

pub fn short_sha(sha: &str) -> &str {
    let len = sha.len().min(7);
    &sha[..len]
}

pub fn valid_repo_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 100
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn valid_subdir(subdir: &str) -> bool {
    !subdir.is_empty() && subdir.len() <= 200 && subdir.split('/').all(valid_repo_segment)
}

pub fn valid_git_ref(git_ref: &str) -> bool {
    !git_ref.is_empty()
        && git_ref.len() <= 128
        && !git_ref.contains("..")
        && !git_ref.starts_with('/')
        && !git_ref.ends_with('/')
        && git_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

pub fn valid_commit_sha(sha: &str) -> bool {
    (7..=64).contains(&sha.len()) && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn split_optional_ref_from_url_path(path: &str) -> Result<(&str, Option<String>)> {
    match path.rsplit_once('@') {
        Some((left, right)) if !left.is_empty() => {
            ensure!(valid_git_ref(right), "Git 分支或标签名称无效：{right}");
            Ok((left, Some(right.to_owned())))
        }
        _ => Ok((path, None)),
    }
}

/// Parse a Git plugin source reference into a normalized `GitSourceSpec` + optional requested ref.
/// Returns `Ok(None)` if the input looks like a local filesystem path.
pub fn parse_git_source(input: &str) -> Result<Option<ParsedGitInput>> {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }

    if trimmed.contains('\\')
        || trimmed.starts_with('/')
        || trimmed.starts_with('.')
        || trimmed.starts_with('~')
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
        || Path::new(trimmed).exists()
    {
        return Ok(None);
    }

    if trimmed.starts_with("git@") {
        bail!("暂仅支持 HTTPS Git 仓库地址或 owner/repo 简写（如 https://github.com/owner/repo）");
    }

    if let Ok(url) = Url::parse(trimmed) {
        // Windows drive letters like C:\... parse as URL with 1-char scheme.
        if url.scheme().len() <= 1 {
            return Ok(None);
        }
        ensure!(
            !trimmed.contains("/..") && !trimmed.contains("../"),
            "Git 仓库地址不能包含越界路径 .."
        );
        if url.scheme().eq_ignore_ascii_case("http") {
            bail!("Git 插件仓库地址仅支持 HTTPS 协议");
        }
        if !url.scheme().eq_ignore_ascii_case("https") {
            bail!(
                "Git 插件仓库地址仅支持 HTTPS 协议（不支持 {}）",
                url.scheme()
            );
        }
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "Git 仓库地址不能携带用户名或密码凭据"
        );
        let host = url
            .host_str()
            .context("Git 仓库地址缺少主机名")?
            .to_ascii_lowercase();
        ensure!(
            !is_blocked_local_host(&host),
            "Git 插件仓库禁止访问本机回环或链路本地地址"
        );
        let host_authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };

        let raw_path = url.path().trim_matches('/');
        let raw_segments: Vec<&str> = raw_path
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        ensure!(
            raw_segments.len() >= 2,
            "Git 仓库地址格式无效，应至少包含组织名与仓库名"
        );

        if host == "github.com" || host == "www.github.com" {
            return parse_github_url(&raw_segments);
        }
        if host == "gitlab.com" || host == "www.gitlab.com" {
            return parse_gitlab_url(&host_authority, &raw_segments);
        }
        if matches!(host.as_str(), "codeberg.org" | "gitee.com" | "gitea.com") {
            return parse_gitea_url(&host_authority, &raw_segments);
        }
        return parse_generic_url(&host_authority, raw_path);
    }

    // Shorthand: owner/repo[/subdir][@ref]
    let (path_part, requested_ref) = match trimmed.split_once('@') {
        Some((left, right)) => {
            ensure!(valid_git_ref(right), "Git 分支或标签名无效：{right}");
            (left, Some(right.to_owned()))
        }
        None => (trimmed, None),
    };
    let parts: Vec<&str> = path_part.split('/').collect();
    if parts.len() < 2 {
        return Ok(None);
    }
    let owner = parts[0];
    let repo = parts[1].trim_end_matches(".git");
    if !valid_repo_segment(owner) || !valid_repo_segment(repo) {
        return Ok(None);
    }
    let subdir = if parts.len() > 2 {
        let sub = parts[2..].join("/");
        ensure!(valid_subdir(&sub), "Git 子目录路径无效：{sub}");
        Some(sub)
    } else {
        None
    };

    Ok(Some(ParsedGitInput {
        source: GitSourceSpec {
            host_kind: GitHostKind::GitHub,
            repo_url: format!("https://github.com/{owner}/{repo}"),
            repo_slug: format!("{owner}/{repo}"),
            subdir,
        },
        requested_ref,
    }))
}

fn parse_github_url(segments: &[&str]) -> Result<Option<ParsedGitInput>> {
    if segments.len() >= 4 && segments[2] == "tree" {
        let owner = segments[0];
        let repo = segments[1].trim_end_matches(".git");
        ensure!(
            valid_repo_segment(owner) && valid_repo_segment(repo),
            "GitHub 仓库名称无效"
        );
        let git_ref = segments[3];
        ensure!(valid_git_ref(git_ref), "GitHub 分支或标签名无效");
        let subdir = if segments.len() > 4 {
            let sub = segments[4..].join("/");
            ensure!(valid_subdir(&sub), "GitHub 子目录路径无效");
            Some(sub)
        } else {
            None
        };
        return Ok(Some(ParsedGitInput {
            source: GitSourceSpec {
                host_kind: GitHostKind::GitHub,
                repo_url: format!("https://github.com/{owner}/{repo}"),
                repo_slug: format!("{owner}/{repo}"),
                subdir,
            },
            requested_ref: Some(git_ref.to_owned()),
        }));
    }

    if segments.len() >= 4 && segments[2] == "releases" {
        let owner = segments[0];
        let repo = segments[1].trim_end_matches(".git");
        ensure!(
            valid_repo_segment(owner) && valid_repo_segment(repo),
            "GitHub 仓库名称无效"
        );
        if segments.len() == 4 && segments[3].eq_ignore_ascii_case("latest") {
            return Ok(Some(ParsedGitInput {
                source: GitSourceSpec {
                    host_kind: GitHostKind::GitHub,
                    repo_url: format!("https://github.com/{owner}/{repo}"),
                    repo_slug: format!("{owner}/{repo}"),
                    subdir: None,
                },
                requested_ref: None,
            }));
        }
        if segments.len() >= 5 && segments[3] == "tag" {
            let tag = segments[4..].join("/");
            ensure!(valid_git_ref(&tag), "GitHub 标签名无效");
            return Ok(Some(ParsedGitInput {
                source: GitSourceSpec {
                    host_kind: GitHostKind::GitHub,
                    repo_url: format!("https://github.com/{owner}/{repo}"),
                    repo_slug: format!("{owner}/{repo}"),
                    subdir: None,
                },
                requested_ref: Some(tag),
            }));
        }
        bail!("不支持的 GitHub Releases 路径格式");
    }

    let joined = segments.join("/");
    let (clean_path, requested_ref) = split_optional_ref_from_url_path(&joined)?;
    let parts: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    ensure!(
        parts.len() == 2,
        "不支持的 GitHub 路径格式，请使用 https://github.com/owner/repo 或 /tree/<分支>/<子目录>"
    );
    let owner = parts[0];
    let repo = parts[1].trim_end_matches(".git");
    ensure!(
        valid_repo_segment(owner) && valid_repo_segment(repo),
        "GitHub 仓库名称无效"
    );

    Ok(Some(ParsedGitInput {
        source: GitSourceSpec {
            host_kind: GitHostKind::GitHub,
            repo_url: format!("https://github.com/{owner}/{repo}"),
            repo_slug: format!("{owner}/{repo}"),
            subdir: None,
        },
        requested_ref,
    }))
}

fn parse_gitlab_url(host: &str, segments: &[&str]) -> Result<Option<ParsedGitInput>> {
    if let Some(dash_pos) = segments.windows(2).position(|w| w == ["-", "tree"]) {
        ensure!(
            dash_pos >= 2 && segments.len() > dash_pos + 2,
            "GitLab 仓库地址格式无效"
        );
        let mut repo_parts: Vec<String> = segments[..dash_pos]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        if let Some(last) = repo_parts.last_mut() {
            *last = last.trim_end_matches(".git").to_owned();
        }
        for part in &repo_parts {
            ensure!(valid_repo_segment(part), "GitLab 仓库路径无效");
        }
        let git_ref = segments[dash_pos + 2];
        ensure!(valid_git_ref(git_ref), "GitLab 分支或标签名无效");
        let subdir = if segments.len() > dash_pos + 3 {
            let sub = segments[dash_pos + 3..].join("/");
            ensure!(valid_subdir(&sub), "GitLab 子目录路径无效");
            Some(sub)
        } else {
            None
        };
        let slug = repo_parts.join("/");
        return Ok(Some(ParsedGitInput {
            source: GitSourceSpec {
                host_kind: GitHostKind::GitLab,
                repo_url: format!("https://{host}/{slug}"),
                repo_slug: slug,
                subdir,
            },
            requested_ref: Some(git_ref.to_owned()),
        }));
    }

    let joined = segments.join("/");
    let (clean_path, requested_ref) = split_optional_ref_from_url_path(&joined)?;
    let mut parts: Vec<String> = clean_path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    ensure!(parts.len() >= 2, "GitLab 地址格式无效");
    if let Some(last) = parts.last_mut() {
        *last = last.trim_end_matches(".git").to_owned();
    }
    for part in &parts {
        ensure!(valid_repo_segment(part), "GitLab 仓库路径无效");
    }
    let slug = parts.join("/");
    Ok(Some(ParsedGitInput {
        source: GitSourceSpec {
            host_kind: GitHostKind::GitLab,
            repo_url: format!("https://{host}/{slug}"),
            repo_slug: slug,
            subdir: None,
        },
        requested_ref,
    }))
}

fn parse_gitea_url(host: &str, segments: &[&str]) -> Result<Option<ParsedGitInput>> {
    if segments.len() >= 5 && segments[2] == "src" && matches!(segments[3], "branch" | "tag") {
        let owner = segments[0];
        let repo = segments[1].trim_end_matches(".git");
        ensure!(
            valid_repo_segment(owner) && valid_repo_segment(repo),
            "Git 仓库名称无效"
        );
        let git_ref = segments[4];
        ensure!(valid_git_ref(git_ref), "Git 分支或标签名无效");
        let subdir = if segments.len() > 5 {
            let sub = segments[5..].join("/");
            ensure!(valid_subdir(&sub), "Git 子目录路径无效");
            Some(sub)
        } else {
            None
        };
        let slug = format!("{owner}/{repo}");
        return Ok(Some(ParsedGitInput {
            source: GitSourceSpec {
                host_kind: GitHostKind::Gitea,
                repo_url: format!("https://{host}/{slug}"),
                repo_slug: slug,
                subdir,
            },
            requested_ref: Some(git_ref.to_owned()),
        }));
    }

    if segments.len() >= 4 && segments[2] == "tree" {
        let owner = segments[0];
        let repo = segments[1].trim_end_matches(".git");
        ensure!(
            valid_repo_segment(owner) && valid_repo_segment(repo),
            "Git 仓库名称无效"
        );
        let git_ref = segments[3];
        ensure!(valid_git_ref(git_ref), "Git 分支或标签名无效");
        let subdir = if segments.len() > 4 {
            let sub = segments[4..].join("/");
            ensure!(valid_subdir(&sub), "Git 子目录路径无效");
            Some(sub)
        } else {
            None
        };
        let slug = format!("{owner}/{repo}");
        return Ok(Some(ParsedGitInput {
            source: GitSourceSpec {
                host_kind: GitHostKind::Gitea,
                repo_url: format!("https://{host}/{slug}"),
                repo_slug: slug,
                subdir,
            },
            requested_ref: Some(git_ref.to_owned()),
        }));
    }

    let joined = segments.join("/");
    let (clean_path, requested_ref) = split_optional_ref_from_url_path(&joined)?;
    let parts: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    ensure!(parts.len() >= 2, "Git 仓库地址格式无效");
    let owner = parts[0];
    let repo = parts[1].trim_end_matches(".git");
    ensure!(
        valid_repo_segment(owner) && valid_repo_segment(repo),
        "Git 仓库名称无效"
    );
    let subdir = if parts.len() > 2 {
        let sub = parts[2..].join("/");
        ensure!(valid_subdir(&sub), "Git 子目录路径无效");
        Some(sub)
    } else {
        None
    };
    let slug = format!("{owner}/{repo}");
    Ok(Some(ParsedGitInput {
        source: GitSourceSpec {
            host_kind: GitHostKind::Gitea,
            repo_url: format!("https://{host}/{slug}"),
            repo_slug: slug,
            subdir,
        },
        requested_ref,
    }))
}

fn parse_generic_url(host: &str, raw_path: &str) -> Result<Option<ParsedGitInput>> {
    let (clean_path, requested_ref) = split_optional_ref_from_url_path(raw_path)?;
    let parts: Vec<&str> = clean_path.split('/').filter(|s| !s.is_empty()).collect();
    ensure!(parts.len() >= 2, "Git 仓库地址格式无效");
    for (idx, part) in parts.iter().enumerate() {
        let trimmed = if idx + 1 == parts.len() {
            part.trim_end_matches(".git")
        } else {
            part
        };
        ensure!(valid_repo_segment(trimmed), "Git 仓库路径无效");
    }
    let last_two = &parts[parts.len() - 2..];
    let slug = format!("{}/{}", last_two[0], last_two[1].trim_end_matches(".git"));
    let repo_url = format!("https://{host}/{}", parts.join("/"));
    Ok(Some(ParsedGitInput {
        source: GitSourceSpec {
            host_kind: GitHostKind::Generic,
            repo_url,
            repo_slug: slug,
            subdir: None,
        },
        requested_ref,
    }))
}

#[cfg(test)]
pub(crate) fn test_http_source(
    host_kind: GitHostKind,
    repo_url: &str,
    repo_slug: &str,
    subdir: Option<&str>,
) -> GitSourceSpec {
    GitSourceSpec {
        host_kind,
        repo_url: repo_url.trim_end_matches('/').to_owned(),
        repo_slug: repo_slug.to_owned(),
        subdir: subdir.map(ToOwned::to_owned),
    }
}

/// Parse a Git Smart HTTP `/info/refs?service=git-upload-pack` pkt-line payload.
pub fn parse_info_refs_pkt_lines(bytes: &[u8]) -> Result<RemoteGitRefs> {
    let mut pos = 0;
    let mut lines: Vec<&[u8]> = Vec::new();
    while pos < bytes.len() {
        ensure!(
            pos + 4 <= bytes.len(),
            "Git refs 响应在 pkt-line 头部处被截断"
        );
        let len_hex = std::str::from_utf8(&bytes[pos..pos + 4])
            .context("Git pkt-line 长度头不是合法 UTF-8")?;
        let pkt_len = usize::from_str_radix(len_hex, 16)
            .with_context(|| format!("Git pkt-line 长度无效：{len_hex}"))?;
        pos += 4;
        if pkt_len == 0 || pkt_len == 1 || pkt_len == 2 {
            continue;
        }
        ensure!(pkt_len >= 4, "Git pkt-line 帧长度过小：{pkt_len}");
        let payload_len = pkt_len - 4;
        ensure!(
            pos + payload_len <= bytes.len(),
            "Git pkt-line 负载长度越界"
        );
        let payload = &bytes[pos..pos + payload_len];
        pos += payload_len;
        if payload.starts_with(b"# service=") {
            continue;
        }
        lines.push(payload);
    }

    let mut head_commit: Option<String> = None;
    let mut default_branch: Option<String> = None;
    let mut branch_map: BTreeMap<String, String> = BTreeMap::new();
    let mut tag_map: BTreeMap<String, String> = BTreeMap::new();

    for (idx, raw_line) in lines.iter().enumerate() {
        let (main_bytes, caps_bytes) = match raw_line.iter().position(|&b| b == 0) {
            Some(nul) => (&raw_line[..nul], Some(&raw_line[nul + 1..])),
            None => (*raw_line, None),
        };
        if idx == 0
            && let Some(caps) = caps_bytes
            && let Ok(caps_str) = std::str::from_utf8(caps)
        {
            for token in caps_str.split_whitespace() {
                if let Some(target) = token.strip_prefix("symref=HEAD:")
                    && let Some(branch) = target.strip_prefix("refs/heads/")
                    && valid_git_ref(branch)
                {
                    default_branch = Some(branch.to_owned());
                }
            }
        }
        let line = std::str::from_utf8(main_bytes)
            .context("Git refs 响应包含非 UTF-8 引用名称")?
            .trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            continue;
        }
        let Some((sha, ref_name)) = line.split_once(' ') else {
            continue;
        };
        if ref_name == "capabilities^{}" || !valid_commit_sha(sha) {
            continue;
        }
        let sha = sha.to_ascii_lowercase();
        if ref_name == "HEAD" {
            head_commit = Some(sha);
        } else if let Some(branch) = ref_name.strip_prefix("refs/heads/") {
            branch_map.insert(branch.to_owned(), sha);
        } else if let Some(peeled_tag) = ref_name
            .strip_prefix("refs/tags/")
            .and_then(|s| s.strip_suffix("^{}"))
        {
            tag_map.insert(peeled_tag.to_owned(), sha);
        } else if let Some(tag) = ref_name.strip_prefix("refs/tags/") {
            tag_map.entry(tag.to_owned()).or_insert(sha);
        }
    }

    ensure!(
        !branch_map.is_empty() || !tag_map.is_empty() || head_commit.is_some(),
        "Git 远程仓库不包含任何可用分支或标签"
    );

    if default_branch.is_none()
        && let Some(head_sha) = &head_commit
    {
        for preferred in ["main", "master"] {
            if branch_map.get(preferred).is_some_and(|sha| sha == head_sha) {
                default_branch = Some(preferred.to_owned());
                break;
            }
        }
        if default_branch.is_none() {
            default_branch = branch_map
                .iter()
                .find(|(_, sha)| *sha == head_sha)
                .map(|(name, _)| name.clone());
        }
    }

    let mut branches: Vec<GitRefEntry> = branch_map
        .into_iter()
        .map(|(name, commit_sha)| GitRefEntry { name, commit_sha })
        .collect();
    branches.sort_by(|a, b| {
        let a_default = default_branch.as_deref() == Some(a.name.as_str());
        let b_default = default_branch.as_deref() == Some(b.name.as_str());
        b_default.cmp(&a_default).then_with(|| a.name.cmp(&b.name))
    });

    let mut tags: Vec<GitRefEntry> = tag_map
        .into_iter()
        .map(|(name, commit_sha)| GitRefEntry { name, commit_sha })
        .collect();
    tags.sort_by(|a, b| compare_tags_desc(&a.name, &b.name));

    Ok(RemoteGitRefs {
        default_branch,
        head_commit,
        branches,
        tags,
    })
}

pub fn parse_tolerant_semver(tag: &str) -> Option<semver::Version> {
    let stripped = tag.trim().trim_start_matches(['v', 'V']);
    if let Ok(ver) = semver::Version::parse(stripped) {
        return Some(ver);
    }
    let parts: Vec<&str> = stripped.split('.').collect();
    if parts.len() == 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return semver::Version::parse(&format!("{stripped}.0")).ok();
    }
    None
}

fn compare_tags_desc(a: &str, b: &str) -> std::cmp::Ordering {
    match (parse_tolerant_semver(a), parse_tolerant_semver(b)) {
        (Some(va), Some(vb)) => vb.cmp(&va).then_with(|| b.cmp(a)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b.cmp(a),
    }
}

pub fn classify_requested_ref(refs: &RemoteGitRefs, requested: &str) -> Result<VersionTrack> {
    let trimmed = requested.trim();
    ensure!(valid_git_ref(trimmed), "Git 引用名称无效：{requested}");
    if refs.tags.iter().any(|t| t.name == trimmed) {
        return Ok(VersionTrack::Tag {
            name: trimmed.to_owned(),
        });
    }
    if refs.branches.iter().any(|b| b.name == trimmed) {
        return Ok(VersionTrack::Branch {
            name: trimmed.to_owned(),
        });
    }
    if valid_commit_sha(trimmed) {
        return Ok(VersionTrack::Commit {
            sha: trimmed.to_ascii_lowercase(),
        });
    }
    bail!("远程仓库中不存在分支、标签或有效提交：{trimmed}")
}

pub fn resolve_target(refs: &RemoteGitRefs, track: &VersionTrack) -> Result<ResolvedGitTarget> {
    match track {
        VersionTrack::Latest => {
            if let Some(stable_tag) = refs
                .tags
                .iter()
                .find(|t| parse_tolerant_semver(&t.name).is_some_and(|v| v.pre.is_empty()))
            {
                return Ok(ResolvedGitTarget {
                    ref_display: stable_tag.name.clone(),
                    commit_sha: stable_tag.commit_sha.clone(),
                    tag: Some(stable_tag.name.clone()),
                    branch: None,
                    archive_ref: format!("refs/tags/{}", stable_tag.name),
                });
            }
            if let Some(first_tag) = refs.tags.first() {
                return Ok(ResolvedGitTarget {
                    ref_display: first_tag.name.clone(),
                    commit_sha: first_tag.commit_sha.clone(),
                    tag: Some(first_tag.name.clone()),
                    branch: None,
                    archive_ref: format!("refs/tags/{}", first_tag.name),
                });
            }
            if let Some(default_branch) = &refs.default_branch
                && let Some(entry) = refs.branches.iter().find(|b| b.name == *default_branch)
            {
                return Ok(ResolvedGitTarget {
                    ref_display: entry.name.clone(),
                    commit_sha: entry.commit_sha.clone(),
                    tag: None,
                    branch: Some(entry.name.clone()),
                    archive_ref: entry.name.clone(),
                });
            }
            for fallback in ["main", "master"] {
                if let Some(entry) = refs.branches.iter().find(|b| b.name == fallback) {
                    return Ok(ResolvedGitTarget {
                        ref_display: entry.name.clone(),
                        commit_sha: entry.commit_sha.clone(),
                        tag: None,
                        branch: Some(entry.name.clone()),
                        archive_ref: entry.name.clone(),
                    });
                }
            }
            if let Some(first_branch) = refs.branches.first() {
                return Ok(ResolvedGitTarget {
                    ref_display: first_branch.name.clone(),
                    commit_sha: first_branch.commit_sha.clone(),
                    tag: None,
                    branch: Some(first_branch.name.clone()),
                    archive_ref: first_branch.name.clone(),
                });
            }
            if let Some(head) = &refs.head_commit {
                return Ok(ResolvedGitTarget {
                    ref_display: short_sha(head).to_owned(),
                    commit_sha: head.clone(),
                    tag: None,
                    branch: None,
                    archive_ref: head.clone(),
                });
            }
            bail!("无法从远程仓库解析最新版本")
        }
        VersionTrack::Branch { name } => {
            let entry = refs
                .branches
                .iter()
                .find(|b| b.name == *name)
                .with_context(|| format!("远程仓库中不存在分支：{name}"))?;
            Ok(ResolvedGitTarget {
                ref_display: entry.name.clone(),
                commit_sha: entry.commit_sha.clone(),
                tag: None,
                branch: Some(entry.name.clone()),
                archive_ref: entry.name.clone(),
            })
        }
        VersionTrack::Tag { name } => {
            let entry = refs
                .tags
                .iter()
                .find(|t| t.name == *name)
                .with_context(|| format!("远程仓库中不存在标签：{name}"))?;
            Ok(ResolvedGitTarget {
                ref_display: entry.name.clone(),
                commit_sha: entry.commit_sha.clone(),
                tag: Some(entry.name.clone()),
                branch: None,
                archive_ref: format!("refs/tags/{}", entry.name),
            })
        }
        VersionTrack::Commit { sha } => {
            ensure!(valid_commit_sha(sha), "Git 提交哈希无效：{sha}");
            let lower = sha.to_ascii_lowercase();
            let expanded = refs
                .branches
                .iter()
                .chain(refs.tags.iter())
                .map(|e| &e.commit_sha)
                .chain(refs.head_commit.iter())
                .find(|full| full.starts_with(&lower))
                .cloned()
                .unwrap_or(lower);
            Ok(ResolvedGitTarget {
                ref_display: short_sha(&expanded).to_owned(),
                commit_sha: expanded.clone(),
                tag: None,
                branch: None,
                archive_ref: expanded,
            })
        }
    }
}

fn normalized_routes(routes: &[Route]) -> Vec<Route> {
    if routes.is_empty() {
        vec![Route {
            label: "直连",
            proxy: None,
        }]
    } else {
        routes.to_vec()
    }
}

pub(super) async fn download_bounded(
    url: &str,
    accept: Option<&str>,
    user_agent: Option<&str>,
    max_bytes: usize,
    routes: &[Route],
    allow_local_http: bool,
) -> Result<Option<Vec<u8>>> {
    let parsed = Url::parse(url).context("无法解析 Git 请求地址")?;
    if !allow_local_http {
        ensure!(parsed.scheme() == "https", "仅允许 HTTPS 请求");
    }
    let mut errors = Vec::new();
    for route in normalized_routes(routes) {
        let mut builder = crate::network::client_builder()
            .connect_timeout(Duration::from_secs(6))
            .read_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(45));
        if !allow_local_http {
            builder = builder.https_only(true);
        }
        let client = route
            .apply(builder)?
            .build()
            .context("无法创建 Git 插件网络客户端")?;
        let mut req = client.get(parsed.clone());
        if let Some(accept) = accept {
            req = req.header(reqwest::header::ACCEPT, accept);
        }
        if let Some(ua) = user_agent {
            req = req.header(reqwest::header::USER_AGENT, ua);
        }
        match req.send().await {
            Ok(mut resp) => {
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !resp.status().is_success() {
                    errors.push(format!("{}：HTTP {}", route.label, resp.status().as_u16()));
                    continue;
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|err| request_error(err, "读取 Git 远程响应失败"))?
                {
                    ensure!(
                        bytes.len().saturating_add(chunk.len()) <= max_bytes,
                        "远程 Git 数据超过大小限制（{} MiB）",
                        max_bytes / (1024 * 1024)
                    );
                    bytes.extend_from_slice(&chunk);
                }
                return Ok(Some(bytes));
            }
            Err(err) => {
                let msg = request_error(err, "连接 Git 仓库失败");
                errors.push(format!("{}：{msg}", route.label));
            }
        }
    }
    bail!("请求失败（{}）", errors.join("；"))
}

pub async fn discover_remote_refs(
    source: &GitSourceSpec,
    routes: &[Route],
) -> Result<RemoteGitRefs> {
    #[cfg(test)]
    let allow_local_http = source.repo_url.starts_with("http://127.0.0.1:");
    #[cfg(not(test))]
    let allow_local_http = false;

    let url = source.info_refs_url();
    let bytes = download_bounded(
        &url,
        Some("application/x-git-upload-pack-advertisement"),
        Some("git/2.45.0"),
        MAX_INFO_REFS_BYTES,
        routes,
        allow_local_http,
    )
    .await?
    .with_context(|| format!("未找到 Git 仓库或分支列表：{}", source.repo_display_url()))?;
    parse_info_refs_pkt_lines(&bytes)
}

fn validate_archive_entry_parts(raw_name: &str) -> Result<Vec<String>> {
    ensure!(!raw_name.contains('\0'), "压缩包路径包含空字节");
    ensure!(!raw_name.contains('\\'), "压缩包路径包含非法反斜杠");
    ensure!(!raw_name.starts_with('/'), "压缩包路径不能为绝对路径");
    ensure!(!raw_name.contains(':'), "压缩包路径包含非法驱动器前缀");
    let parts: Vec<String> = raw_name
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    for part in &parts {
        ensure!(
            part != "." && part != "..",
            "压缩包包含越界路径：{raw_name}"
        );
    }
    Ok(parts)
}

pub fn extract_snapshot_zip(
    archive_bytes: &[u8],
    subdir: Option<&str>,
    dest_dir: &Path,
) -> Result<SnapshotStats> {
    let mut archive =
        ZipArchive::new(Cursor::new(archive_bytes)).context("无法解析 Git 快照压缩包")?;
    let mut parsed_entries: Vec<(usize, Vec<String>, bool)> = Vec::new();
    for idx in 0..archive.len() {
        let entry = archive.by_index(idx)?;
        let entry_name = entry
            .name()
            .context("插件压缩包条目路径包含非法编码")?
            .into_owned();
        ensure!(!entry.encrypted(), "不支持加密的 Git 压缩包");
        ensure!(
            !entry.is_symlink()
                && entry
                    .unix_mode()
                    .is_none_or(|mode| matches!(mode & 0o170000, 0 | 0o100000 | 0o040000)),
            "插件压缩包包含不支持的符号链接或特殊文件：{entry_name}"
        );
        ensure!(
            matches!(
                entry.compression(),
                CompressionMethod::Stored | CompressionMethod::Deflated
            ),
            "插件压缩包包含不支持的压缩方式"
        );
        let parts = validate_archive_entry_parts(&entry_name)?;
        if !parts.is_empty() {
            parsed_entries.push((idx, parts, entry.is_dir()));
        }
    }

    // Strip the single top-level wrapper folder produced by GitHub/GitLab/Gitea zip archives.
    let strip_root = parsed_entries
        .first()
        .map(|(_, parts, _)| parts[0].as_str())
        .filter(|root| {
            parsed_entries
                .iter()
                .all(|(_, parts, is_dir)| parts[0] == *root && (*is_dir || parts.len() >= 2))
        })
        .is_some();

    let subdir_parts: Vec<&str> = subdir
        .map(|s| s.split('/').filter(|p| !p.is_empty()).collect())
        .unwrap_or_default();

    fs::create_dir_all(dest_dir)?;

    let mut file_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut file_count = 0usize;
    let mut total_bytes = 0u64;

    for (idx, mut parts, is_dir) in parsed_entries {
        if strip_root {
            parts.remove(0);
        }
        if parts.is_empty() {
            continue;
        }
        if !subdir_parts.is_empty() {
            if parts.len() < subdir_parts.len()
                || !parts.iter().zip(subdir_parts.iter()).all(|(a, b)| a == b)
            {
                continue;
            }
            parts.drain(..subdir_parts.len());
            if parts.is_empty() {
                continue;
            }
        }
        if parts.iter().any(|p| p == ".git") {
            continue;
        }
        if is_dir {
            continue;
        }

        file_count += 1;
        ensure!(
            file_count <= MAX_EXTRACTED_FILES,
            "插件文件数量超过上限（{MAX_EXTRACTED_FILES}）"
        );

        let entry = archive.by_index(idx)?;
        ensure!(
            entry.size() <= MAX_EXTRACTED_BYTES as u64,
            "单个插件文件超过体积上限"
        );
        let remaining = (MAX_EXTRACTED_BYTES as u64).saturating_sub(total_bytes);
        ensure!(entry.size() <= remaining, "插件解压总大小超过 64 MiB 限制");

        let mut content = Vec::with_capacity(entry.size() as usize);
        entry
            .take(remaining.saturating_add(1))
            .read_to_end(&mut content)?;
        ensure!(
            content.len() as u64 <= remaining,
            "插件解压总大小超过 64 MiB 限制"
        );
        total_bytes = total_bytes.saturating_add(content.len() as u64);

        let mut out_path = dest_dir.to_path_buf();
        for part in &parts {
            out_path.push(part);
        }
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, &content)?;

        let rel_posix = parts.join("/");
        let sha = file_hash::hex(Sha256::digest(&content));
        file_hashes.insert(rel_posix, sha);
    }

    ensure!(
        file_count > 0,
        "下载的 Git 快照中未包含有效文件{}",
        subdir
            .map(|s| format!("（子目录：{s}）"))
            .unwrap_or_default()
    );

    Ok(SnapshotStats {
        file_count,
        total_bytes,
        content_sha256: compute_tree_digest(&file_hashes),
    })
}

pub(crate) fn compute_tree_digest(file_hashes: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (path, sha) in file_hashes {
        hasher.update(path.as_bytes());
        hasher.update(b":");
        hasher.update(sha.as_bytes());
        hasher.update(b"\n");
    }
    file_hash::hex(hasher.finalize())
}

pub fn copy_clean_snapshot_dir(source_dir: &Path, dest_dir: &Path) -> Result<SnapshotStats> {
    let canonical = source_dir
        .canonicalize()
        .with_context(|| format!("找不到目录：{}", source_dir.display()))?;
    ensure!(canonical.is_dir(), "路径不是目录：{}", source_dir.display());
    fs::create_dir_all(dest_dir)?;

    let mut file_hashes = BTreeMap::new();
    let mut total_bytes = 0u64;
    copy_dir_recursive(
        &canonical,
        &canonical,
        dest_dir,
        &mut file_hashes,
        &mut total_bytes,
    )?;
    let file_count = file_hashes.len();
    ensure!(file_count > 0, "插件目录不包含任何文件");
    Ok(SnapshotStats {
        file_count,
        total_bytes,
        content_sha256: compute_tree_digest(&file_hashes),
    })
}

fn copy_dir_recursive(
    root: &Path,
    current: &Path,
    dest_root: &Path,
    file_hashes: &mut BTreeMap<String, String>,
    total_bytes: &mut u64,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        ensure!(
            !meta.file_type().is_symlink(),
            "插件目录包含不支持的符号链接：{}",
            path.display()
        );
        let rel = path.strip_prefix(root)?;
        if meta.is_dir() {
            copy_dir_recursive(root, &path, dest_root, file_hashes, total_bytes)?;
        } else if meta.is_file() {
            ensure!(
                file_hashes.len() < MAX_EXTRACTED_FILES,
                "插件文件数量超过上限（{MAX_EXTRACTED_FILES}）"
            );
            let bytes = fs::read(&path)?;
            ensure!(
                total_bytes.saturating_add(bytes.len() as u64) <= MAX_EXTRACTED_BYTES as u64,
                "插件目录总大小超过 64 MiB 限制"
            );
            *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            let dest_path = dest_root.join(rel);
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&dest_path, &bytes)?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            file_hashes.insert(rel_posix, file_hash::hex(Sha256::digest(&bytes)));
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "android", target_os = "ios", target_env = "ohos")))]
async fn git_clone_snapshot_to_dir(
    source: &GitSourceSpec,
    target: &ResolvedGitTarget,
    dest_dir: &Path,
    routes: &[Route],
) -> Result<SnapshotStats> {
    use tokio::process::Command;

    let mut errors = Vec::new();
    for route in normalized_routes(routes) {
        let temp = tempfile::tempdir().context("无法创建临时 Git 检出目录")?;
        let repo_dir = temp.path().join("repo");
        fs::create_dir_all(&repo_dir)?;

        let mut init_args = vec!["init".to_owned(), "-q".to_owned()];
        let mut base_configs = vec![
            "-c".to_owned(),
            "protocol.file.allow=never".to_owned(),
            "-c".to_owned(),
            "submodule.recurse=false".to_owned(),
        ];
        if let Some(proxy) = &route.proxy {
            base_configs.push("-c".to_owned());
            base_configs.push(format!("http.proxy={proxy}"));
        }

        let init_status = Command::new("git")
            .args(&init_args)
            .current_dir(&repo_dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .status()
            .await
            .map_err(|err| anyhow!("未找到系统 git 命令或启动失败：{err}"))?;
        if !init_status.success() {
            errors.push(format!("{}：git init 失败", route.label));
            continue;
        }
        init_args.clear();

        let _ = Command::new("git")
            .args(["remote", "add", "origin", &source.repo_url])
            .current_dir(&repo_dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .status()
            .await?;

        let mut fetch_ok = false;
        for ref_arg in [&target.commit_sha, &target.archive_ref] {
            let mut cmd = Command::new("git");
            cmd.args(&base_configs)
                .args(["fetch", "--depth", "1", "--no-tags", "origin", ref_arg])
                .current_dir(&repo_dir)
                .env("GIT_TERMINAL_PROMPT", "0");
            if let Ok(output) = cmd.output().await
                && output.status.success()
            {
                fetch_ok = true;
                break;
            }
        }
        if !fetch_ok {
            errors.push(format!("{}：git fetch 失败", route.label));
            continue;
        }

        let checkout_out = Command::new("git")
            .args(&base_configs)
            .args(["checkout", "--quiet", "--detach", "FETCH_HEAD"])
            .current_dir(&repo_dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .await?;
        if !checkout_out.status.success() {
            errors.push(format!("{}：git checkout 失败", route.label));
            continue;
        }

        let rev_out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_dir)
            .output()
            .await?;
        if rev_out.status.success() {
            let head_sha = String::from_utf8_lossy(&rev_out.stdout)
                .trim()
                .to_ascii_lowercase();
            ensure!(
                head_sha.starts_with(&target.commit_sha)
                    || target.commit_sha.starts_with(&head_sha),
                "检出的 Git 提交哈希与目标不一致"
            );
        }

        let source_root = match &source.subdir {
            Some(sub) => repo_dir.join(sub),
            None => repo_dir.clone(),
        };
        return copy_clean_snapshot_dir(&source_root, dest_dir);
    }

    bail!("Git 检出快照失败（{}）", errors.join("；"))
}

/// Download ONLY the requested Git snapshot cleanly into `dest_dir` with zero `.git` metadata.
pub async fn fetch_snapshot_to_dir(
    source: &GitSourceSpec,
    target: &ResolvedGitTarget,
    dest_dir: &Path,
    routes: &[Route],
) -> Result<SnapshotStats> {
    #[cfg(test)]
    let allow_local_http = source.repo_url.starts_with("http://127.0.0.1:");
    #[cfg(not(test))]
    let allow_local_http = false;

    let candidates = source.archive_candidates(target);
    let mut last_error: Option<anyhow::Error> = None;
    for url in &candidates {
        match download_bounded(url, None, None, MAX_ARCHIVE_BYTES, routes, allow_local_http).await {
            Ok(Some(bytes)) => {
                return extract_snapshot_zip(&bytes, source.subdir.as_deref(), dest_dir);
            }
            Ok(None) => continue,
            Err(err) => last_error = Some(err),
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios", target_env = "ohos")))]
    if source.host_kind == GitHostKind::Generic {
        return git_clone_snapshot_to_dir(source, target, dest_dir, routes).await;
    }

    if let Some(err) = last_error {
        return Err(err);
    }
    bail!(
        "无法下载 Git 仓库 {}（{}）的快照压缩包",
        source.repo_display_url(),
        target.ref_display
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::{ZipWriter, write::SimpleFileOptions};

    fn make_pkt_line(payload: &str) -> Vec<u8> {
        let len = payload.len() + 4;
        let mut out = format!("{len:04x}").into_bytes();
        out.extend_from_slice(payload.as_bytes());
        out
    }

    #[test]
    fn parses_github_gitlab_gitea_generic_and_local_paths() {
        let gh = parse_git_source("Ive4/Peko-Chrome-Plugin")
            .unwrap()
            .unwrap();
        assert_eq!(gh.source.host_kind, GitHostKind::GitHub);
        assert_eq!(
            gh.source.repo_url,
            "https://github.com/Ive4/Peko-Chrome-Plugin"
        );
        assert_eq!(gh.source.repo_slug, "Ive4/Peko-Chrome-Plugin");
        assert_eq!(gh.requested_ref, None);

        let gh_sub = parse_git_source("https://github.com/ive4/Clash-Plugins/tree/main/nextin")
            .unwrap()
            .unwrap();
        assert_eq!(gh_sub.source.host_kind, GitHostKind::GitHub);
        assert_eq!(gh_sub.source.subdir.as_deref(), Some("nextin"));
        assert_eq!(gh_sub.requested_ref.as_deref(), Some("main"));

        let gl = parse_git_source("https://gitlab.com/group/sub/my-plugin/-/tree/v1.2.0/ext")
            .unwrap()
            .unwrap();
        assert_eq!(gl.source.host_kind, GitHostKind::GitLab);
        assert_eq!(gl.source.repo_url, "https://gitlab.com/group/sub/my-plugin");
        assert_eq!(gl.source.subdir.as_deref(), Some("ext"));
        assert_eq!(gl.requested_ref.as_deref(), Some("v1.2.0"));

        let cb = parse_git_source("https://codeberg.org/alice/plugin/src/tag/v0.5.0")
            .unwrap()
            .unwrap();
        assert_eq!(cb.source.host_kind, GitHostKind::Gitea);
        assert_eq!(cb.source.repo_url, "https://codeberg.org/alice/plugin");
        assert_eq!(cb.requested_ref.as_deref(), Some("v0.5.0"));

        let generic_repo = parse_git_source("https://git.example.com/team/custom.git@dev")
            .unwrap()
            .unwrap();
        assert_eq!(generic_repo.source.host_kind, GitHostKind::Generic);
        assert_eq!(
            generic_repo.source.repo_url,
            "https://git.example.com/team/custom.git"
        );
        assert_eq!(generic_repo.requested_ref.as_deref(), Some("dev"));

        assert!(parse_git_source("/tmp/local-plugin").unwrap().is_none());
        assert!(parse_git_source("./local-plugin").unwrap().is_none());
        assert!(parse_git_source(r"C:\plugins\demo").unwrap().is_none());

        assert!(parse_git_source("http://github.com/a/b").is_err());
        assert!(parse_git_source("https://user:pass@github.com/a/b").is_err());
        assert!(parse_git_source("https://127.0.0.1/a/b").is_err());
        assert!(parse_git_source("https://github.com/a/b/tree/../evil").is_err());
    }

    #[test]
    fn parses_pkt_lines_peels_annotated_tags_and_sorts_semver() {
        let head_sha = "1111111111111111111111111111111111111111";
        let dev_sha = "2222222222222222222222222222222222222222";
        let tag_obj_sha = "3333333333333333333333333333333333333333";
        let tag_v110_commit = "4444444444444444444444444444444444444444";
        let tag_v12_commit = "5555555555555555555555555555555555555555";
        let rc_commit = "6666666666666666666666666666666666666666";

        let mut payload = Vec::new();
        payload.extend(make_pkt_line("# service=git-upload-pack\n"));
        payload.extend(b"0000");
        payload.extend(make_pkt_line(&format!(
            "{head_sha} HEAD\0multi_ack symref=HEAD:refs/heads/main agent=git/2.45.0\n"
        )));
        payload.extend(make_pkt_line(&format!("{head_sha} refs/heads/main\n")));
        payload.extend(make_pkt_line(&format!("{dev_sha} refs/heads/dev\n")));
        payload.extend(make_pkt_line(&format!(
            "{tag_v12_commit} refs/tags/v1.2.0\n"
        )));
        payload.extend(make_pkt_line(&format!("{tag_obj_sha} refs/tags/v1.10.0\n")));
        payload.extend(make_pkt_line(&format!(
            "{tag_v110_commit} refs/tags/v1.10.0^{{}}\n"
        )));
        payload.extend(make_pkt_line(&format!(
            "{rc_commit} refs/tags/v2.0.0-rc.1\n"
        )));
        payload.extend(b"0000");

        let refs = parse_info_refs_pkt_lines(&payload).unwrap();
        assert_eq!(refs.default_branch.as_deref(), Some("main"));
        assert_eq!(refs.branches[0].name, "main");
        assert_eq!(refs.tags[0].name, "v2.0.0-rc.1");
        assert_eq!(refs.tags[1].name, "v1.10.0");
        assert_eq!(refs.tags[1].commit_sha, tag_v110_commit);

        // Latest skips prerelease v2.0.0-rc.1 and chooses stable v1.10.0.
        let latest = resolve_target(&refs, &VersionTrack::Latest).unwrap();
        assert_eq!(latest.ref_display, "v1.10.0");
        assert_eq!(latest.commit_sha, tag_v110_commit);
    }

    #[test]
    fn extract_snapshot_zip_strips_root_and_never_writes_git_dir() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default();
            zip.start_file("repo-abc/.git/config", opts).unwrap();
            std::io::Write::write_all(&mut zip, b"[core]\n").unwrap();
            zip.start_file("repo-abc/.git/HEAD", opts).unwrap();
            std::io::Write::write_all(&mut zip, b"ref: refs/heads/main\n").unwrap();
            zip.start_file("repo-abc/manifest.json", opts).unwrap();
            std::io::Write::write_all(
                &mut zip,
                b"{\"manifest_version\":3,\"name\":\"Demo\",\"version\":\"1.0.0\"}",
            )
            .unwrap();
            zip.start_file("repo-abc/popup/popup.js", opts).unwrap();
            std::io::Write::write_all(&mut zip, b"console.log('ok');").unwrap();
            zip.finish().unwrap();
        }
        let temp = tempfile::tempdir().unwrap();
        let stats = extract_snapshot_zip(&cursor.into_inner(), None, temp.path()).unwrap();
        assert_eq!(stats.file_count, 2);
        assert!(temp.path().join("manifest.json").is_file());
        assert!(temp.path().join("popup/popup.js").is_file());
        assert!(!temp.path().join(".git").exists());

        // Path traversal is rejected.
        let mut evil = Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut evil);
            let opts = SimpleFileOptions::default();
            zip.start_file("repo-abc/../escape.txt", opts).unwrap();
            std::io::Write::write_all(&mut zip, b"bad").unwrap();
            zip.finish().unwrap();
        }
        let temp2 = tempfile::tempdir().unwrap();
        assert!(extract_snapshot_zip(&evil.into_inner(), None, temp2.path()).is_err());
    }
}
