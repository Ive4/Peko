//! Manifest schema, validation and matching for import plugins.

use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const SUPPORTED_API_VERSION: u32 = 2;
pub const MAX_PLUGIN_BYTES: usize = 1024 * 1024;
pub const DEFAULT_MAX_REQUESTS: u8 = 1;
pub const MAX_REQUESTS_LIMIT: u8 = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub api_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_entry")]
    pub entry: String,
    #[serde(default, rename = "match")]
    pub matcher: MatchSpec,
    #[serde(default)]
    pub lifecycle: LifecycleSpec,
    #[serde(default)]
    pub input: Option<RawInputSpec>,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    #[serde(default)]
    pub permissions: PermissionsSpec,
}

fn default_entry() -> String {
    "entry.js".to_owned()
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchSpec {
    #[serde(default)]
    pub schemes: Vec<String>,
    #[serde(default)]
    pub url_prefixes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleSpec {
    #[serde(default)]
    pub before_activate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawInputSpec {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub placeholder: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub visible_when: Option<FieldCondition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldType {
    Text,
    Secret,
    Checkbox,
    Select,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldOption {
    pub value: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldCondition {
    pub field: String,
    #[serde(default)]
    pub equals: Option<String>,
    #[serde(default, rename = "in")]
    pub one_of: Vec<String>,
}

impl FieldCondition {
    pub fn matches(&self, values: &std::collections::BTreeMap<String, String>) -> bool {
        let current = values.get(&self.field).map(String::as_str).unwrap_or("");
        if let Some(expected) = &self.equals
            && current != expected
        {
            return false;
        }
        if !self.one_of.is_empty() && !self.one_of.iter().any(|item| item == current) {
            return false;
        }
        self.equals.is_some() || !self.one_of.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: FieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub placeholder: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub options: Vec<FieldOption>,
    #[serde(default)]
    pub advanced: bool,
    #[serde(default)]
    pub visible_when: Option<FieldCondition>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionsSpec {
    #[serde(default)]
    pub network: NetworkPermissions,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkPermissions {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default = "default_https_only")]
    pub https_only: bool,
    #[serde(default = "default_max_requests")]
    pub max_requests: u8,
}

impl Default for NetworkPermissions {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            https_only: default_https_only(),
            max_requests: default_max_requests(),
        }
    }
}

fn default_https_only() -> bool {
    true
}

fn default_max_requests() -> u8 {
    DEFAULT_MAX_REQUESTS
}

pub fn validate_plugin_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty() && id.len() <= 64,
        "插件 ID 长度必须在 1 到 64 个字符之间"
    );
    ensure!(
        !id.contains("..")
            && !id.starts_with('.')
            && !id.ends_with('.')
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "插件 ID 只能包含 ASCII 字母、数字、点、短横线或下划线"
    );
    Ok(())
}

fn validate_entry_filename(entry: &str) -> Result<()> {
    ensure!(
        !entry.is_empty()
            && entry.len() <= 128
            && !entry.contains('/')
            && !entry.contains('\\')
            && !entry.contains("..")
            && entry.ends_with(".js"),
        "插件入口必须是同目录下的 .js 文件名"
    );
    Ok(())
}

fn validate_field_key(key: &str) -> Result<()> {
    ensure!(
        !key.is_empty()
            && key.len() <= 64
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "插件字段键名无效：{key}"
    );
    Ok(())
}

impl PluginManifest {
    pub fn parse_json(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_PLUGIN_BYTES,
            "插件清单超过 1 MiB 大小限制"
        );
        let manifest: Self = serde_json::from_slice(bytes).context("无法解析插件 manifest.json")?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.api_version == SUPPORTED_API_VERSION,
            "不支持的插件 api_version：{}（当前仅支持 {}）",
            self.api_version,
            SUPPORTED_API_VERSION
        );
        validate_plugin_id(&self.id)?;
        ensure!(
            !self.name.trim().is_empty() && self.name.len() <= 128,
            "插件名称不能为空且不能超过 128 字节"
        );
        ensure!(
            !self.version.trim().is_empty() && self.version.len() <= 64,
            "插件版本不能为空且不能超过 64 字节"
        );
        ensure!(self.description.len() <= 512, "插件描述不能超过 512 字节");
        validate_entry_filename(&self.entry)?;

        for scheme in &self.matcher.schemes {
            ensure!(
                !scheme.is_empty()
                    && scheme.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'+' | b'-' | b'.'))
                    && scheme.as_bytes()[0].is_ascii_lowercase(),
                "插件匹配的 scheme 无效：{scheme}"
            );
        }

        let mut seen_keys = BTreeSet::new();
        for field in &self.fields {
            validate_field_key(&field.key)?;
            ensure!(
                seen_keys.insert(field.key.as_str()),
                "插件清单包含重复字段键名：{}",
                field.key
            );
            ensure!(
                !field.label.trim().is_empty() && field.label.len() <= 128,
                "插件字段标签无效：{}",
                field.key
            );
            ensure!(
                field.description.len() <= 256,
                "插件字段说明不能超过 256 字节：{}",
                field.key
            );
            ensure!(
                field.placeholder.len() <= 256,
                "插件字段占位提示不能超过 256 字节：{}",
                field.key
            );
            match field.kind {
                FieldType::Select => {
                    ensure!(
                        !field.options.is_empty() && field.options.len() <= 32,
                        "插件 select 字段必须提供 1 到 32 个选项：{}",
                        field.key
                    );
                    let mut option_values = BTreeSet::new();
                    for opt in &field.options {
                        ensure!(
                            !opt.value.trim().is_empty() && opt.value.len() <= 64,
                            "插件 select 选项值无效：{}",
                            field.key
                        );
                        ensure!(
                            option_values.insert(opt.value.as_str()),
                            "插件 select 字段包含重复选项值：{}",
                            opt.value
                        );
                        ensure!(
                            !opt.label.trim().is_empty() && opt.label.len() <= 128,
                            "插件 select 选项标签无效：{}",
                            opt.value
                        );
                    }
                    if let Some(default) = &field.default {
                        ensure!(
                            option_values.contains(default.as_str()),
                            "插件 select 字段默认值不在 options 中：{}",
                            field.key
                        );
                    }
                }
                FieldType::Checkbox => {
                    ensure!(
                        field.options.is_empty(),
                        "非 select 字段不能声明 options：{}",
                        field.key
                    );
                    if let Some(default) = &field.default {
                        ensure!(
                            matches!(default.as_str(), "true" | "false"),
                            "插件 checkbox 字段默认值必须为 true 或 false：{}",
                            field.key
                        );
                    }
                }
                FieldType::Text | FieldType::Secret => {
                    ensure!(
                        field.options.is_empty(),
                        "非 select 字段不能声明 options：{}",
                        field.key
                    );
                }
            }
        }

        for field in &self.fields {
            if let Some(cond) = &field.visible_when {
                validate_condition(cond, Some(&field.key), &seen_keys)?;
            }
        }
        if let Some(input) = &self.input {
            ensure!(input.label.len() <= 128, "插件输入栏标签不能超过 128 字节");
            ensure!(
                input.placeholder.len() <= 256,
                "插件输入栏占位提示不能超过 256 字节"
            );
            ensure!(
                input.description.len() <= 256,
                "插件输入栏说明不能超过 256 字节"
            );
            if let Some(cond) = &input.visible_when {
                validate_condition(cond, None, &seen_keys)?;
            }
        }

        ensure!(
            self.permissions.network.max_requests <= MAX_REQUESTS_LIMIT,
            "插件声明的 max_requests 超过上限 {MAX_REQUESTS_LIMIT}"
        );
        for host in &self.permissions.network.allowed_hosts {
            validate_host_pattern(host)?;
        }
        Ok(())
    }

    pub fn matches_input(&self, input: &str) -> bool {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some((scheme, _)) = trimmed.split_once("://") {
            let lower = scheme.to_ascii_lowercase();
            if self.matcher.schemes.iter().any(|item| item == &lower) {
                return true;
            }
        }
        self.matcher
            .url_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && trimmed.starts_with(prefix))
    }

    pub fn is_secret_field(&self, key: &str) -> bool {
        self.fields
            .iter()
            .any(|field| field.key == key && field.kind == FieldType::Secret)
    }

    pub fn default_field_values(&self) -> std::collections::BTreeMap<String, String> {
        let mut values = std::collections::BTreeMap::new();
        for field in &self.fields {
            let default = match field.kind {
                FieldType::Select => field
                    .default
                    .clone()
                    .or_else(|| field.options.first().map(|opt| opt.value.clone()))
                    .unwrap_or_default(),
                FieldType::Checkbox => field.default.clone().unwrap_or_else(|| "false".to_owned()),
                FieldType::Text | FieldType::Secret => field.default.clone().unwrap_or_default(),
            };
            if !default.is_empty() {
                values.insert(field.key.clone(), default);
            }
        }
        values
    }

    pub fn is_field_visible(
        &self,
        field: &FieldSpec,
        values: &std::collections::BTreeMap<String, String>,
    ) -> bool {
        field
            .visible_when
            .as_ref()
            .is_none_or(|cond| cond.matches(values))
    }

    pub fn raw_input_visible(&self, values: &std::collections::BTreeMap<String, String>) -> bool {
        match &self.input {
            Some(spec) => {
                spec.enabled
                    && spec
                        .visible_when
                        .as_ref()
                        .is_none_or(|cond| cond.matches(values))
            }
            None => {
                !self.matcher.schemes.is_empty()
                    || !self.matcher.url_prefixes.is_empty()
                    || self.fields.is_empty()
            }
        }
    }

    pub fn raw_input_required(&self, values: &std::collections::BTreeMap<String, String>) -> bool {
        self.raw_input_visible(values) && self.input.as_ref().is_some_and(|spec| spec.required)
    }

    pub fn has_primary_visible_fields(
        &self,
        values: &std::collections::BTreeMap<String, String>,
    ) -> bool {
        self.raw_input_visible(values)
            || self.fields.iter().any(|field| {
                !field.advanced
                    && field.kind != FieldType::Select
                    && self.is_field_visible(field, values)
            })
    }

    pub fn has_visible_advanced_fields(
        &self,
        values: &std::collections::BTreeMap<String, String>,
    ) -> bool {
        self.fields
            .iter()
            .any(|field| field.advanced && self.is_field_visible(field, values))
    }

    pub fn should_expand_advanced(
        &self,
        values: &std::collections::BTreeMap<String, String>,
    ) -> bool {
        self.has_visible_advanced_fields(values) && !self.has_primary_visible_fields(values)
    }

    pub fn filter_visible_fields(
        &self,
        values: &std::collections::BTreeMap<String, String>,
    ) -> std::collections::BTreeMap<String, String> {
        let mut out = std::collections::BTreeMap::new();
        for field in &self.fields {
            if !self.is_field_visible(field, values) {
                continue;
            }
            if let Some(val) = values.get(&field.key) {
                out.insert(field.key.clone(), val.clone());
            }
        }
        for (key, value) in values {
            if !self.fields.iter().any(|field| field.key == *key) {
                out.insert(key.clone(), value.clone());
            }
        }
        out
    }

    pub fn validate_submission(
        &self,
        raw_input: Option<&str>,
        values: &std::collections::BTreeMap<String, String>,
        saved_secrets: &BTreeSet<String>,
    ) -> Result<()> {
        let auto_matched_raw = values.is_empty()
            && raw_input.is_some_and(|raw| !raw.trim().is_empty() && self.matches_input(raw));
        if auto_matched_raw {
            return Ok(());
        }
        if self.raw_input_required(values) && raw_input.is_none_or(|raw| raw.trim().is_empty()) {
            let label = self
                .input
                .as_ref()
                .map(|spec| spec.label.trim())
                .filter(|label| !label.is_empty())
                .unwrap_or("导入输入");
            bail!("请填写必填项：{label}");
        }
        for field in &self.fields {
            if !self.is_field_visible(field, values) {
                continue;
            }
            let raw_val = values.get(&field.key).map(String::as_str).unwrap_or("");
            match field.kind {
                FieldType::Text => {
                    if field.required && raw_val.trim().is_empty() {
                        bail!("请填写必填项：{}", field.label);
                    }
                }
                FieldType::Secret => {
                    if field.required && raw_val.is_empty() && !saved_secrets.contains(&field.key) {
                        bail!("请填写必填项：{}", field.label);
                    }
                }
                FieldType::Checkbox => {
                    if !raw_val.is_empty() && !matches!(raw_val, "true" | "false") {
                        bail!("字段 {} 的值必须为 true 或 false", field.label);
                    }
                    if field.required && raw_val != "true" {
                        bail!("请勾选必填项：{}", field.label);
                    }
                }
                FieldType::Select => {
                    if !raw_val.is_empty() && !field.options.iter().any(|opt| opt.value == raw_val)
                    {
                        bail!("字段 {} 的选项值无效", field.label);
                    }
                    if field.required && raw_val.trim().is_empty() {
                        bail!("请选择必填项：{}", field.label);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn check_request_url(&self, url: &Url, input_hosts: &BTreeSet<String>) -> Result<()> {
        match url.scheme() {
            "https" => {}
            "http" if !self.permissions.network.https_only => {}
            "http" => bail!("插件未声明允许 HTTP，仅允许 HTTPS 请求"),
            other => bail!("插件请求不支持协议：{other}"),
        }
        ensure!(
            url.username().is_empty() && url.password().is_none(),
            "插件请求地址不能在 URL 中携带基础认证凭据"
        );
        let host = url
            .host_str()
            .context("插件请求地址缺少主机名")?
            .to_ascii_lowercase();
        ensure!(
            !is_blocked_local_host(&host),
            "插件禁止访问本机回环或链路本地地址"
        );
        let allowed = self
            .permissions
            .network
            .allowed_hosts
            .iter()
            .any(|pattern| host_matches_pattern(&host, pattern, input_hosts));
        ensure!(
            allowed,
            "插件请求的主机 {host} 不在 manifest.json 声明的 allowed_hosts 白名单中"
        );
        Ok(())
    }
}

fn validate_condition(
    cond: &FieldCondition,
    owner_key: Option<&str>,
    known_keys: &BTreeSet<&str>,
) -> Result<()> {
    validate_field_key(&cond.field)?;
    ensure!(
        known_keys.contains(cond.field.as_str()),
        "visible_when 引用的字段不存在：{}",
        cond.field
    );
    if let Some(owner) = owner_key {
        ensure!(
            cond.field != owner,
            "visible_when 不能引用字段自身：{owner}"
        );
    }
    ensure!(
        cond.equals.is_some() || !cond.one_of.is_empty(),
        "visible_when 必须至少指定 equals 或 in 条件"
    );
    Ok(())
}

fn validate_host_pattern(pattern: &str) -> Result<()> {
    if pattern == "*" || pattern == "*input-host*" {
        return Ok(());
    }
    let domain = pattern.strip_prefix("*.").unwrap_or(pattern);
    ensure!(
        !domain.is_empty()
            && !domain.contains('*')
            && !domain.contains('/')
            && !domain.contains(':')
            && domain
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
        "插件 allowed_hosts 模式无效：{pattern}"
    );
    Ok(())
}

fn host_matches_pattern(host: &str, pattern: &str, input_hosts: &BTreeSet<String>) -> bool {
    if pattern == "*" {
        return true;
    }
    if pattern == "*input-host*" {
        return input_hosts.contains(host);
    }
    let pattern = pattern.to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.ends_with(&format!(".{suffix}")) && host.len() > suffix.len() + 1
    } else {
        host == pattern
    }
}

pub(crate) fn is_blocked_local_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare == "localhost" || bare.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        };
    }
    false
}

/// Extract normalized hostnames from raw input and field values so `*input-host*`
/// only authorizes hosts explicitly supplied by the user.
pub fn collect_input_hosts(
    raw_input: Option<&str>,
    fields: &std::collections::BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    for candidate in raw_input
        .into_iter()
        .chain(fields.values().map(String::as_str))
    {
        extract_hosts_from_str(candidate, &mut hosts);
    }
    hosts
}

fn extract_hosts_from_str(text: &str, out: &mut BTreeSet<String>) {
    if let Ok(url) = Url::parse(text.trim()) {
        if let Some(host) = url.host_str()
            && matches!(url.scheme(), "http" | "https")
        {
            out.insert(host.to_ascii_lowercase());
        }
        for (_, value) in url.query_pairs() {
            if let Ok(nested) = Url::parse(value.trim())
                && matches!(nested.scheme(), "http" | "https")
                && let Some(host) = nested.host_str()
            {
                out.insert(host.to_ascii_lowercase());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_validates_and_matches_schemes_and_hosts() {
        let raw = serde_json::json!({
            "api_version": 2,
            "id": "example.nextin",
            "name": "Nextin",
            "version": "1.0.0",
            "match": { "schemes": ["nextin"], "url_prefixes": ["https://sub.example.invalid/"] },
            "lifecycle": { "before_activate": true },
            "fields": [
                { "key": "uri", "label": "URI", "type": "text", "required": true },
                { "key": "token", "label": "Token", "type": "secret" }
            ],
            "permissions": {
                "network": {
                    "allowed_hosts": ["*.example.invalid", "*input-host*"],
                    "https_only": true,
                    "max_requests": 3
                }
            }
        });
        let manifest = PluginManifest::parse_json(&serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(
            manifest.matches_input("nextin://install?url=https%3A%2F%2Fcdn.other.invalid%2Fsub")
        );
        assert!(manifest.matches_input("https://sub.example.invalid/abc"));
        assert!(!manifest.matches_input("https://unrelated.invalid/abc"));
        assert!(manifest.is_secret_field("token"));
        assert!(!manifest.is_secret_field("uri"));

        let hosts = collect_input_hosts(
            Some("nextin://install?url=https%3A%2F%2Fcdn.other.invalid%2Fsub"),
            &Default::default(),
        );
        assert!(
            manifest
                .check_request_url(
                    &Url::parse("https://api.example.invalid/v1").unwrap(),
                    &hosts
                )
                .is_ok()
        );
        assert!(
            manifest
                .check_request_url(
                    &Url::parse("https://cdn.other.invalid/sub").unwrap(),
                    &hosts
                )
                .is_ok()
        );
        assert!(
            manifest
                .check_request_url(&Url::parse("https://evil.invalid/steal").unwrap(), &hosts)
                .is_err()
        );
        assert!(
            manifest
                .check_request_url(&Url::parse("https://127.0.0.1/controller").unwrap(), &hosts)
                .is_err()
        );
    }

    #[test]
    fn v2_rejects_v1_and_validates_select_conditions_and_submission() {
        let v1 = serde_json::json!({
            "api_version": 1,
            "id": "example.v1",
            "name": "Legacy",
            "version": "1.0.0"
        });
        assert!(PluginManifest::parse_json(&serde_json::to_vec(&v1).unwrap()).is_err());

        let v2 = serde_json::json!({
            "api_version": 2,
            "id": "example.v2",
            "name": "V2",
            "version": "2.0.0",
            "match": { "url_prefixes": ["nextin://install-config?"] },
            "input": {
                "enabled": true,
                "label": "导入链接",
                "placeholder": "nextin://install-config?...",
                "required": true,
                "visible_when": { "field": "mode", "equals": "link" }
            },
            "fields": [
                {
                    "key": "mode",
                    "label": "方式",
                    "type": "select",
                    "default": "account",
                    "options": [
                        { "value": "account", "label": "账号" },
                        { "value": "link", "label": "链接" },
                        { "value": "direct", "label": "直链" }
                    ]
                },
                {
                    "key": "email",
                    "label": "邮箱",
                    "type": "secret",
                    "required": true,
                    "visible_when": { "field": "mode", "equals": "account" }
                },
                {
                    "key": "direct_url",
                    "label": "直链地址",
                    "type": "secret",
                    "advanced": true,
                    "required": true,
                    "visible_when": { "field": "mode", "in": ["account", "direct"] }
                }
            ]
        });
        let manifest = PluginManifest::parse_json(&serde_json::to_vec(&v2).unwrap()).unwrap();
        let mut values = manifest.default_field_values();
        assert_eq!(values.get("mode").map(String::as_str), Some("account"));
        assert!(!manifest.raw_input_visible(&values));
        assert!(!manifest.should_expand_advanced(&values));

        // Account mode requires both email and direct_url; saved_secrets can satisfy secret.
        assert!(
            manifest
                .validate_submission(None, &values, &BTreeSet::new())
                .is_err()
        );
        values.insert("email".into(), "a@b.c".into());
        assert!(
            manifest
                .validate_submission(None, &values, &BTreeSet::from(["direct_url".into()]))
                .is_ok()
        );

        // Link mode requires raw_input and hides email/direct_url.
        values.insert("mode".into(), "link".into());
        assert!(manifest.raw_input_visible(&values));
        assert!(
            manifest
                .validate_submission(None, &values, &BTreeSet::new())
                .is_err()
        );
        assert!(
            manifest
                .validate_submission(
                    Some("nextin://install-config?url=https://a.invalid"),
                    &values,
                    &BTreeSet::new()
                )
                .is_ok()
        );

        // Direct mode has only select + advanced visible field => auto-expand advanced.
        values.insert("mode".into(), "direct".into());
        assert!(!manifest.raw_input_visible(&values));
        assert!(manifest.should_expand_advanced(&values));

        // Auto-matched deeplink with empty fields skips form-required enforcement.
        assert!(
            manifest
                .validate_submission(
                    Some("nextin://install-config?url=https://a.invalid"),
                    &std::collections::BTreeMap::new(),
                    &BTreeSet::new(),
                )
                .is_ok()
        );

        // Invalid visible_when target must fail manifest validation.
        let mut broken = v2.clone();
        broken["fields"][1]["visible_when"]["field"] = serde_json::json!("missing");
        assert!(PluginManifest::parse_json(&serde_json::to_vec(&broken).unwrap()).is_err());
    }
}
