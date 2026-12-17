use crate::{config::Language, messages, network};
use std::borrow::Cow;

type TranslateReason = fn(&str, Language) -> Cow<'_, str>;

pub enum CheckErrorText<'a> {
    RetrySummary(Cow<'a, str>),
    Detail(Cow<'a, str>),
}

impl<'a> CheckErrorText<'a> {
    pub fn into_text(self) -> Cow<'a, str> {
        match self {
            Self::RetrySummary(text) | Self::Detail(text) => text,
        }
    }
}

pub fn localize_check_error(error: &str, language: Language) -> Cow<'_, str> {
    localize_check_error_with(error, language, crate::error_message::localize).into_text()
}

pub fn localize_check_error_with(
    error: &str,
    language: Language,
    translate_reason: TranslateReason,
) -> CheckErrorText<'_> {
    for (prefix, timed_out) in [
        ("检查更新失败（已尝试 ", false),
        ("检查更新超时（已尝试 ", true),
    ] {
        let Some(rest) = error.strip_prefix(prefix) else {
            continue;
        };
        let Some((attempts, detail)) = rest.split_once(" 次）") else {
            return CheckErrorText::Detail(error.into());
        };
        let Ok(count) = attempts.parse::<usize>() else {
            return CheckErrorText::Detail(error.into());
        };
        let detail = if detail.is_empty() {
            None
        } else if let Some(detail) = detail.strip_prefix('：') {
            Some(detail)
        } else {
            return CheckErrorText::Detail(error.into());
        };
        if language == Language::SimplifiedChinese {
            return CheckErrorText::RetrySummary(error.into());
        }
        let summary = match (timed_out, count) {
            (false, 1) => messages::update_check_failed_once(language).into(),
            (false, _) => messages::update_check_failed_after(language, count),
            (true, 1) => messages::update_check_timed_out_once(language).into(),
            (true, _) => messages::update_check_timed_out_after(language, count),
        };
        let text = match detail {
            Some(detail) => messages::update_check_with_detail(
                language,
                check_detail(detail, language, translate_reason),
                summary,
            ),
            None => summary,
        };
        return CheckErrorText::RetrySummary(text.into());
    }
    CheckErrorText::Detail(if language == Language::SimplifiedChinese {
        error.into()
    } else {
        check_detail(error, language, translate_reason)
    })
}

fn check_detail(
    error: &str,
    language: Language,
    translate_reason: TranslateReason,
) -> Cow<'_, str> {
    if let Some(body) = error.strip_suffix("（已尝试可用代理和直连）") {
        let prerelease = body.strip_prefix("暂时无法获取预发布版本列表：");
        let mut details = String::new();
        for (index, detail) in prerelease.unwrap_or(body).split('；').enumerate() {
            let translated = check_route(detail, language, translate_reason);
            if index > 0 {
                details.push_str(if translated == detail {
                    "；"
                } else {
                    messages::download_route_error_separator(language)
                });
            }
            details.push_str(&translated);
        }
        let details = messages::download_route_error_tried_all(language, details);
        return if prerelease.is_some() {
            messages::update_check_prerelease_failed(language, details).into()
        } else {
            details.into()
        };
    }
    check_route(error, language, translate_reason)
}

fn check_route(error: &str, language: Language, translate_reason: TranslateReason) -> Cow<'_, str> {
    if let Some((route, detail)) = error.split_once('：')
        && let Some(label) = network::localized_route_label(route, language)
    {
        return messages::download_route_error(
            language,
            check_reason(detail, language, translate_reason),
            label,
        )
        .into();
    }
    check_reason(error, language, translate_reason)
}

fn check_reason(
    error: &str,
    language: Language,
    translate_reason: TranslateReason,
) -> Cow<'_, str> {
    for (prefix, label) in [
        ("GitHub API", "GitHub API"),
        (
            "Release 订阅",
            messages::update_check_release_feed(language),
        ),
        ("安装包信息", messages::update_check_package_info(language)),
        ("下载", messages::update_check_download(language)),
    ] {
        if let Some(reason) = error.strip_prefix(prefix) {
            let reason = match reason {
                "连接超时" => Some(messages::update_check_connection_timeout(language)),
                "证书校验失败，请检查系统时间或代理证书" => {
                    Some(messages::update_check_certificate_failed(language))
                }
                "域名解析失败" => Some(messages::update_check_dns_failed(language)),
                "代理连接失败" => Some(messages::update_check_proxy_failed(language)),
                "网络连接失败" => Some(messages::update_check_network_failed(language)),
                _ => None,
            };
            if let Some(reason) = reason {
                return messages::update_check_target_reason(language, reason, label).into();
            }
        }
    }
    match error {
        "预发布检查未完成" => return super::incomplete_preview(language).into(),
        "GitHub 暂时限制请求，请稍后再试" => {
            return messages::update_check_rate_limited(language).into();
        }
        "Release 信息格式无效" => {
            return messages::update_check_invalid_release_information(language).into();
        }
        "Release 订阅格式无效" => {
            return messages::update_check_invalid_release_feed(language).into();
        }
        _ => {}
    }
    if let Some(minutes) = error
        .strip_prefix("GitHub 暂时限制请求，请约 ")
        .and_then(|value| value.strip_suffix(" 分钟后再试"))
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|minutes| *minutes > 0)
    {
        return if minutes == 1 {
            messages::update_check_rate_limited_after_one_minute(language).into()
        } else {
            messages::update_check_rate_limited_after_minutes(language, minutes).into()
        };
    }
    if let Some(rest) = error.strip_prefix("Release 订阅返回 HTTP ")
        && let Some((status, target)) = rest.split_once("，重定向至 ")
    {
        return messages::update_check_release_feed_redirect(language, status, target).into();
    }
    if let Some(target) = error.strip_prefix("Release 订阅重定向至 ") {
        return messages::update_check_release_feed_redirect_target(language, target).into();
    }
    if let Some(status) = error.strip_prefix("GitHub 返回 HTTP ") {
        return messages::update_check_github_status(language, status).into();
    }
    translate_reason(error, language)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckFailureKind {
    Redirect,
    RateLimited,
    Certificate,
    MissingPackage,
    Network,
    InvalidMetadata,
}

pub fn classify_check_error(error: &str) -> CheckFailureKind {
    if error.contains("HTTP 301")
        || error.contains("HTTP 308")
        || error.contains("Moved Permanently")
        || error.contains("Permanent Redirect")
        || error.contains("重定向至")
        || error.contains("redirecting to")
    {
        CheckFailureKind::Redirect
    } else if error.contains("GitHub 暂时限制请求")
        || error.contains("rate limiting")
        || error.contains("HTTP 429")
        || error.contains("HTTP 403")
    {
        CheckFailureKind::RateLimited
    } else if error.contains("证书校验失败") || error.contains("certificate verification") {
        CheckFailureKind::Certificate
    } else if error.contains("缺少本平台安装包或校验文件")
        || error.contains("no automatic installer")
    {
        CheckFailureKind::MissingPackage
    } else if error.contains("超时")
        || error.contains("timed out")
        || error.contains("连接失败")
        || error.contains("connection failed")
        || error.contains("域名解析失败")
        || error.contains("DNS resolution")
        || error.contains("网络不可用")
        || error.contains("network unavailable")
    {
        CheckFailureKind::Network
    } else {
        CheckFailureKind::InvalidMetadata
    }
}

pub fn extract_github_releases_redirect(error: &str) -> Option<String> {
    let valid_slug = |value: &str| {
        !value.is_empty()
            && value != "."
            && value != ".."
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    for (start, _) in error.match_indices("https://github.com/") {
        let rest = &error[start..];
        let end = rest
            .find(|ch: char| {
                ch.is_whitespace()
                    || matches!(
                        ch,
                        '（' | '('
                            | '）'
                            | ')'
                            | '；'
                            | ';'
                            | '，'
                            | ','
                            | '。'
                            | '"'
                            | '\''
                            | '<'
                            | '>'
                            | '`'
                    )
            })
            .unwrap_or(rest.len());
        let Ok(url) = reqwest::Url::parse(&rest[..end]) else {
            continue;
        };
        if url.scheme() != "https"
            || url.host_str() != Some("github.com")
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            continue;
        }
        let Some(mut segments) = url.path_segments() else {
            continue;
        };
        let (Some(owner), Some(repo), Some(section)) =
            (segments.next(), segments.next(), segments.next())
        else {
            continue;
        };
        if valid_slug(owner) && valid_slug(repo) && section == "releases" {
            return Some(format!("https://github.com/{owner}/{repo}/releases"));
        }
    }
    None
}

pub fn check_failure_guidance(error: &str, language: Language) -> String {
    let kind = classify_check_error(error);
    let mut guidance = match kind {
        CheckFailureKind::Redirect => messages::update_check_guidance_redirect(language).to_owned(),
        CheckFailureKind::RateLimited => {
            messages::update_check_guidance_rate_limited(language).to_owned()
        }
        CheckFailureKind::Certificate => {
            messages::update_check_guidance_certificate(language).to_owned()
        }
        CheckFailureKind::MissingPackage => {
            messages::update_check_guidance_missing_package(language).to_owned()
        }
        CheckFailureKind::Network => messages::update_check_guidance_network(language).to_owned(),
        CheckFailureKind::InvalidMetadata => {
            messages::update_check_guidance_invalid_metadata(language).to_owned()
        }
    };
    if kind == CheckFailureKind::Redirect
        && let Some(url) = extract_github_releases_redirect(error)
        && url != super::metadata::RELEASES
    {
        guidance.push('\n');
        guidance.push_str(&messages::update_check_guidance_redirect_detected(
            language, url,
        ));
    }
    guidance
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_update_checks_translate_retries_and_keep_provider_details() {
        let reason = "检查更新失败（已尝试 4 次）：系统网络：更新校验文件格式无效: 提供方原文";
        assert_eq!(
            localize_check_error(reason, Language::English),
            "Update check failed after 4 attempts: System network: The update checksum file is invalid: 提供方原文"
        );
        assert_eq!(
            localize_check_error(reason, Language::SimplifiedChinese),
            reason
        );
        assert_eq!(
            localize_check_error("检查更新超时（已尝试 1 次）", Language::English),
            "Update check timed out after 1 attempt"
        );
        assert_eq!(
            localize_check_error("预发布检查未完成", Language::English),
            "Pre-release check incomplete"
        );
        assert_eq!(
            localize_check_error(
                "直连：GitHub 暂时限制请求，请约 1 分钟后再试",
                Language::English
            ),
            "Direct: GitHub is temporarily rate limiting requests; retry in about 1 minute"
        );
        assert_eq!(
            localize_check_error(
                "直连：GitHub 暂时限制请求，请约 25 分钟后再试",
                Language::English
            ),
            "Direct: GitHub is temporarily rate limiting requests; retry in about 25 minutes"
        );
    }

    #[test]
    fn check_failure_guidance_classifies_redirects_extracts_target_and_rejects_unsafe_urls() {
        let redirect_err = "检查更新失败（已尝试 4 次）：内核代理：GitHub 返回 HTTP 301 Moved Permanently；Release 订阅返回 HTTP 301 Moved Permanently，重定向至 https://github.com/Ive4/Peko-Moved/releases/latest（已尝试可用代理和直连）";
        assert_eq!(
            classify_check_error(redirect_err),
            CheckFailureKind::Redirect
        );
        assert_eq!(
            extract_github_releases_redirect(redirect_err).as_deref(),
            Some("https://github.com/Ive4/Peko-Moved/releases")
        );
        let zh = check_failure_guidance(redirect_err, Language::SimplifiedChinese);
        assert!(zh.contains("处理建议：") && zh.contains("查看 Release"));
        assert!(zh.contains("检测到的发布页：https://github.com/Ive4/Peko-Moved/releases"));
        let en = check_failure_guidance(redirect_err, Language::English);
        assert!(en.contains("How to resolve:") && en.contains("View releases"));
        assert!(en.contains("Detected releases page: https://github.com/Ive4/Peko-Moved/releases"));

        assert_eq!(
            localize_check_error(redirect_err, Language::English),
            "Update check failed after 4 attempts: Core proxy: GitHub returned HTTP 301 Moved Permanently; Release feed returned HTTP 301 Moved Permanently, redirecting to https://github.com/Ive4/Peko-Moved/releases/latest (tried available proxies and direct connections)"
        );

        assert!(
            extract_github_releases_redirect("https://user:pass@github.com/Ive4/Peko/releases")
                .is_none()
        );
        assert!(extract_github_releases_redirect("https://github.com/../Peko/releases").is_none());
        assert_eq!(
            classify_check_error(
                "检查更新失败（已尝试 4 次）：内核代理：GitHub 暂时限制请求，请稍后再试"
            ),
            CheckFailureKind::RateLimited
        );
        assert_eq!(
            classify_check_error("检查更新失败（已尝试 4 次）：直连：Release 订阅域名解析失败"),
            CheckFailureKind::Network
        );
        assert_eq!(
            classify_check_error(
                "检查更新失败（已尝试 4 次）：直连：证书校验失败，请检查系统时间或代理证书"
            ),
            CheckFailureKind::Certificate
        );
    }
}
