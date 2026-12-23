//! Persistent HarmonyOS app settings stored in `<filesDir>/app-settings.json`.

use anyhow::{Context, Result, ensure};
use peko_client_core::config::atomic_write;
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};
use url::Url;

pub(crate) const APP_SETTINGS_FILE: &str = "app-settings.json";
const MAX_SETTINGS_BYTES: u64 = 64 * 1024;
const MAX_DELAY_URL_LEN: usize = 512;

pub(crate) const DEFAULT_MODE: &str = "rule";
pub(crate) const DEFAULT_THEME_MODE: &str = "system";
pub(crate) const DEFAULT_DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub(crate) const DEFAULT_LOG_LEVEL: &str = "info";

fn default_mode() -> String {
    DEFAULT_MODE.to_owned()
}

fn default_theme_mode() -> String {
    DEFAULT_THEME_MODE.to_owned()
}

fn default_delay_test_url() -> String {
    DEFAULT_DELAY_TEST_URL.to_owned()
}

fn default_log_level() -> String {
    DEFAULT_LOG_LEVEL.to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    #[serde(default)]
    pub accent_index: u8,
    #[serde(default = "default_delay_test_url")]
    pub delay_test_url: String,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            mode: default_mode(),
            ipv6: false,
            theme_mode: default_theme_mode(),
            accent_index: 0,
            delay_test_url: default_delay_test_url(),
            log_level: default_log_level(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsPatch {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub ipv6: Option<bool>,
    #[serde(default)]
    pub theme_mode: Option<String>,
    #[serde(default)]
    pub accent_index: Option<i64>,
    #[serde(default)]
    pub delay_test_url: Option<String>,
    #[serde(default)]
    pub log_level: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SettingsDiff {
    pub mode_changed: bool,
    pub log_level_changed: bool,
    pub ipv6_changed: bool,
}

pub fn normalize_mode(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "rule" | "global" | "direct" => Ok(lower),
        _ => anyhow::bail!("Invalid proxy mode: expected rule, global, or direct"),
    }
}

pub fn normalize_theme_mode(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "system" | "light" | "dark" => Ok(lower),
        _ => anyhow::bail!("Invalid theme mode: expected system, light, or dark"),
    }
}

pub fn normalize_log_level(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "debug" => Ok("debug".to_owned()),
        "info" => Ok("info".to_owned()),
        "warn" | "warning" => Ok("warning".to_owned()),
        "error" | "err" => Ok("error".to_owned()),
        _ => anyhow::bail!("Invalid log level: expected debug, info, warning, or error"),
    }
}

pub fn normalize_delay_test_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= MAX_DELAY_URL_LEN,
        "Invalid delay test URL length"
    );
    let parsed = Url::parse(trimmed).context("Invalid delay test URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https") && parsed.host().is_some(),
        "Delay test URL must use http or https with a valid host"
    );
    Ok(trimmed.to_owned())
}

impl AppSettings {
    pub fn validate_and_normalize(&mut self) -> Result<()> {
        self.mode = normalize_mode(&self.mode)?;
        self.theme_mode = normalize_theme_mode(&self.theme_mode)?;
        ensure!(self.accent_index <= 5, "Accent index must be in 0..=5");
        self.delay_test_url = normalize_delay_test_url(&self.delay_test_url)?;
        self.log_level = normalize_log_level(&self.log_level)?;
        Ok(())
    }

    pub fn apply_patch(&self, patch: &AppSettingsPatch) -> Result<(Self, SettingsDiff)> {
        let mut next = self.clone();
        if let Some(mode) = &patch.mode {
            next.mode = normalize_mode(mode)?;
        }
        if let Some(ipv6) = patch.ipv6 {
            next.ipv6 = ipv6;
        }
        if let Some(theme_mode) = &patch.theme_mode {
            next.theme_mode = normalize_theme_mode(theme_mode)?;
        }
        if let Some(accent_index) = patch.accent_index {
            ensure!(
                (0..=5).contains(&accent_index),
                "Accent index must be in 0..=5"
            );
            next.accent_index = accent_index as u8;
        }
        if let Some(delay_test_url) = &patch.delay_test_url {
            next.delay_test_url = normalize_delay_test_url(delay_test_url)?;
        }
        if let Some(log_level) = &patch.log_level {
            next.log_level = normalize_log_level(log_level)?;
        }
        next.validate_and_normalize()?;
        let diff = SettingsDiff {
            mode_changed: next.mode != self.mode,
            log_level_changed: next.log_level != self.log_level,
            ipv6_changed: next.ipv6 != self.ipv6,
        };
        Ok((next, diff))
    }
}

pub fn load(root: &Path) -> Result<AppSettings> {
    ensure!(
        root.is_absolute(),
        "Expected an absolute application files directory"
    );
    let path = root.join(APP_SETTINGS_FILE);
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(AppSettings::default()),
        Err(error) => return Err(error).context("Unable to open app settings"),
    };
    let mut bytes = Vec::new();
    file.take(MAX_SETTINGS_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_SETTINGS_BYTES,
        "App settings file is too large"
    );
    let mut settings: AppSettings =
        serde_json::from_slice(&bytes).context("Invalid app settings JSON")?;
    if settings.validate_and_normalize().is_err() {
        // Recover gracefully from corrupted field values rather than locking out the UI.
        settings.mode = normalize_mode(&settings.mode).unwrap_or_else(|_| default_mode());
        settings.theme_mode =
            normalize_theme_mode(&settings.theme_mode).unwrap_or_else(|_| default_theme_mode());
        if settings.accent_index > 5 {
            settings.accent_index = 0;
        }
        settings.delay_test_url = normalize_delay_test_url(&settings.delay_test_url)
            .unwrap_or_else(|_| default_delay_test_url());
        settings.log_level =
            normalize_log_level(&settings.log_level).unwrap_or_else(|_| default_log_level());
    }
    Ok(settings)
}

pub fn save(root: &Path, settings: &AppSettings) -> Result<()> {
    ensure!(
        root.is_absolute(),
        "Expected an absolute application files directory"
    );
    let mut validated = settings.clone();
    validated.validate_and_normalize()?;
    let bytes = serde_json::to_vec_pretty(&validated)?;
    atomic_write(&root.join(APP_SETTINGS_FILE), &bytes)
}

pub fn update(root: &Path, patch: &AppSettingsPatch) -> Result<(AppSettings, SettingsDiff)> {
    let current = load(root)?;
    let (next, diff) = current.apply_patch(patch)?;
    save(root, &next)?;
    Ok((next, diff))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_roundtrip_work() {
        let dir = tempfile::tempdir().unwrap();
        let initial = load(dir.path()).unwrap();
        assert_eq!(initial, AppSettings::default());
        assert_eq!(initial.mode, "rule");
        assert!(!initial.ipv6);
        assert_eq!(initial.theme_mode, "system");
        assert_eq!(initial.accent_index, 0);
        assert_eq!(initial.delay_test_url, DEFAULT_DELAY_TEST_URL);
        assert_eq!(initial.log_level, "info");

        let (updated, diff) = update(
            dir.path(),
            &AppSettingsPatch {
                mode: Some("GLOBAL".into()),
                ipv6: Some(true),
                theme_mode: Some("dark".into()),
                accent_index: Some(3),
                delay_test_url: Some("https://cp.cloudflare.com/generate_204".into()),
                log_level: Some("warn".into()),
            },
        )
        .unwrap();
        assert!(diff.mode_changed);
        assert!(diff.ipv6_changed);
        assert!(diff.log_level_changed);
        assert_eq!(updated.mode, "global");
        assert!(updated.ipv6);
        assert_eq!(updated.theme_mode, "dark");
        assert_eq!(updated.accent_index, 3);
        assert_eq!(updated.log_level, "warning");
        assert_eq!(load(dir.path()).unwrap(), updated);
    }

    #[test]
    fn rejects_invalid_patches_without_modifying_disk() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &AppSettings::default()).unwrap();
        for patch in [
            AppSettingsPatch {
                mode: Some("invalid".into()),
                ..Default::default()
            },
            AppSettingsPatch {
                theme_mode: Some("sepia".into()),
                ..Default::default()
            },
            AppSettingsPatch {
                accent_index: Some(6),
                ..Default::default()
            },
            AppSettingsPatch {
                accent_index: Some(-1),
                ..Default::default()
            },
            AppSettingsPatch {
                delay_test_url: Some("ftp://example.com".into()),
                ..Default::default()
            },
            AppSettingsPatch {
                log_level: Some("trace".into()),
                ..Default::default()
            },
        ] {
            assert!(update(dir.path(), &patch).is_err());
        }
        assert_eq!(load(dir.path()).unwrap(), AppSettings::default());
    }
}
