//! Single JSON action dispatcher for HarmonyOS `appAction(filesDir, requestJson)`.

use crate::{
    app_settings::{self, AppSettingsPatch},
    runtime_api, subscriptions,
};
use anyhow::{Context, Result, ensure};
use peko_client_core::config::Language;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum AppRequest {
    // Multi-subscription manager
    ProfileList,
    ProfileImportUrl {
        url: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default, rename = "ageKey")]
        age_key: Option<String>,
        #[serde(default)]
        activate: Option<bool>,
    },
    ProfileImportYaml {
        #[serde(default)]
        name: Option<String>,
        yaml: String,
    },
    ProfileSelect {
        id: String,
    },
    ProfileRefresh {
        id: String,
    },
    ProfileRename {
        id: String,
        name: String,
    },
    ProfileDelete {
        id: String,
    },
    ProfileReadYaml {
        id: String,
    },
    ProfileSaveYaml {
        id: String,
        yaml: String,
    },

    // App settings
    SettingsGet,
    SettingsUpdate {
        patch: AppSettingsPatch,
    },

    // Live / offline runtime control
    ProxiesList,
    ProxySelect {
        group: String,
        proxy: String,
    },
    ProxyDelay {
        proxy: String,
        #[serde(default)]
        url: Option<String>,
        #[serde(default, rename = "timeoutMs")]
        timeout_ms: Option<u64>,
    },
    ProxyGroupDelay {
        group: String,
        #[serde(default)]
        url: Option<String>,
        #[serde(default, rename = "timeoutMs")]
        timeout_ms: Option<u64>,
    },
    RuntimeSnapshot,
    ConnectionsList {
        #[serde(default)]
        search: Option<String>,
    },
    ConnectionClose {
        id: String,
    },
    ConnectionsCloseAll,
    RulesList {
        #[serde(default)]
        search: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
    LogsRead {
        #[serde(default)]
        level: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
    NetworkCheck,
}

/// Dispatch one JSON app action against `root` and return `{ "ok": true, ... }` or
/// `{ "ok": false, "error": "..." }`.
pub fn handle_app_action(root: &Path, request_json: &str) -> String {
    let language = parse_language(request_json);
    match execute_request(root, request_json) {
        Ok(mut payload) => {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("ok".into(), Value::Bool(true));
            }
            payload.to_string()
        }
        Err(error) => {
            let safe_msg = peko_client_core::subscription::format_notice(&error)
                .unwrap_or_else(|| format!("{error:#}"));
            let localized =
                peko_client_core::error_message::localize(&safe_msg, language).into_owned();
            json!({
                "ok": false,
                "error": localized,
            })
            .to_string()
        }
    }
}

fn parse_language(request_json: &str) -> Language {
    let Ok(value) = serde_json::from_str::<Value>(request_json) else {
        return Language::SimplifiedChinese;
    };
    match value.get("language").and_then(Value::as_str) {
        Some("en") => Language::English,
        _ => Language::SimplifiedChinese,
    }
}

fn execute_request(root: &Path, request_json: &str) -> Result<Value> {
    ensure!(
        root.is_absolute(),
        "Expected an absolute application files directory"
    );
    let request: AppRequest =
        serde_json::from_str(request_json).context("Invalid app action JSON")?;
    let rt = runtime_api::runtime();

    match request {
        AppRequest::ProfileList => {
            let outcome = subscriptions::list_profiles(root)?;
            Ok(json!({
                "activeId": outcome.active_id,
                "profiles": outcome.profiles,
            }))
        }
        AppRequest::ProfileImportUrl {
            url,
            name,
            age_key,
            activate,
        } => {
            let outcome = rt.block_on(subscriptions::import_url(
                root,
                &url,
                name.as_deref(),
                age_key.as_deref(),
                activate,
            ))?;
            let needs_reconnect = outcome.active_changed && runtime_api::is_vpn_active(root);
            Ok(json!({
                "id": outcome.id,
                "name": outcome.profile.name,
                "activeId": outcome.active_id,
                "profile": outcome.profile,
                "needsReconnect": needs_reconnect,
            }))
        }
        AppRequest::ProfileImportYaml { name, yaml } => {
            let outcome = subscriptions::import_yaml(root, name.as_deref(), &yaml)?;
            let needs_reconnect = outcome.active_changed && runtime_api::is_vpn_active(root);
            Ok(json!({
                "id": outcome.id,
                "name": outcome.profile.name,
                "activeId": outcome.active_id,
                "profile": outcome.profile,
                "needsReconnect": needs_reconnect,
            }))
        }
        AppRequest::ProfileSelect { id } => {
            let outcome = subscriptions::select_profile(root, &id)?;
            let needs_reconnect = outcome.changed && runtime_api::is_vpn_active(root);
            Ok(json!({
                "activeId": outcome.active_id,
                "needsReconnect": needs_reconnect,
            }))
        }
        AppRequest::ProfileRefresh { id } => {
            let outcome = rt.block_on(subscriptions::refresh_profile(root, &id))?;
            let needs_reconnect = outcome.active_changed && runtime_api::is_vpn_active(root);
            Ok(json!({
                "id": outcome.id,
                "name": outcome.profile.name,
                "activeId": outcome.active_id,
                "profile": outcome.profile,
                "needsReconnect": needs_reconnect,
            }))
        }
        AppRequest::ProfileRename { id, name } => {
            let summary = subscriptions::rename_profile(root, &id, &name)?;
            Ok(json!({
                "id": summary.id,
                "name": summary.name,
                "profile": summary,
            }))
        }
        AppRequest::ProfileDelete { id } => {
            let outcome = subscriptions::delete_profile(root, &id)?;
            let needs_reconnect = outcome.active_changed && runtime_api::is_vpn_active(root);
            Ok(json!({
                "id": outcome.id,
                "activeId": outcome.active_id,
                "needsReconnect": needs_reconnect,
            }))
        }
        AppRequest::ProfileReadYaml { id } => {
            let outcome = subscriptions::read_profile_yaml(root, &id)?;
            Ok(json!({
                "id": outcome.id,
                "name": outcome.name,
                "yaml": outcome.yaml,
            }))
        }
        AppRequest::ProfileSaveYaml { id, yaml } => {
            let outcome = subscriptions::save_profile_yaml(root, &id, &yaml)?;
            let needs_reconnect = outcome.active_changed && runtime_api::is_vpn_active(root);
            Ok(json!({
                "id": outcome.id,
                "name": outcome.profile.name,
                "activeId": outcome.active_id,
                "profile": outcome.profile,
                "needsReconnect": needs_reconnect,
            }))
        }
        AppRequest::SettingsGet => {
            let settings = app_settings::load(root)?;
            Ok(json!({ "settings": settings }))
        }
        AppRequest::SettingsUpdate { patch } => {
            let (settings, diff) = app_settings::update(root, &patch)?;
            let is_live = runtime_api::live_controller(root).is_some();
            let mut applied_live = false;
            let mut needs_reconnect = diff.ipv6_changed && runtime_api::is_vpn_active(root);

            if is_live && (diff.mode_changed || diff.log_level_changed) {
                let mode_arg = diff.mode_changed.then_some(settings.mode.as_str());
                let log_arg = diff
                    .log_level_changed
                    .then_some(settings.log_level.as_str());
                match rt.block_on(runtime_api::patch_live_config(root, mode_arg, log_arg)) {
                    Ok(true) => applied_live = true,
                    Ok(false) | Err(_) => needs_reconnect = true,
                }
            }

            Ok(json!({
                "settings": settings,
                "appliedLive": applied_live,
                "needsReconnect": needs_reconnect,
            }))
        }
        AppRequest::ProxiesList => {
            let result = rt.block_on(runtime_api::proxies_list(root))?;
            Ok(serde_json::to_value(result)?)
        }
        AppRequest::ProxySelect { group, proxy } => {
            rt.block_on(runtime_api::proxy_select(root, &group, &proxy))?;
            Ok(json!({
                "group": group,
                "proxy": proxy,
            }))
        }
        AppRequest::ProxyDelay {
            proxy,
            url,
            timeout_ms,
        } => {
            let delay_ms = rt.block_on(runtime_api::proxy_delay(
                root,
                &proxy,
                url.as_deref(),
                timeout_ms,
            ))?;
            Ok(json!({
                "proxy": proxy,
                "delayMs": delay_ms,
            }))
        }
        AppRequest::ProxyGroupDelay {
            group,
            url,
            timeout_ms,
        } => {
            let results = rt.block_on(runtime_api::proxy_group_delay(
                root,
                &group,
                url.as_deref(),
                timeout_ms,
            ))?;
            Ok(json!({
                "group": group,
                "results": results,
            }))
        }
        AppRequest::RuntimeSnapshot => {
            let result = rt.block_on(runtime_api::runtime_snapshot(root))?;
            Ok(serde_json::to_value(result)?)
        }
        AppRequest::ConnectionsList { search } => {
            let result = rt.block_on(runtime_api::connections_list(root, search.as_deref()))?;
            Ok(serde_json::to_value(result)?)
        }
        AppRequest::ConnectionClose { id } => {
            rt.block_on(runtime_api::connection_close(root, &id))?;
            Ok(json!({ "id": id }))
        }
        AppRequest::ConnectionsCloseAll => {
            rt.block_on(runtime_api::connections_close_all(root))?;
            Ok(json!({}))
        }
        AppRequest::RulesList { search, limit } => {
            let result = rt.block_on(runtime_api::rules_list(root, search.as_deref(), limit))?;
            Ok(serde_json::to_value(result)?)
        }
        AppRequest::LogsRead { level, limit } => {
            let result = rt.block_on(runtime_api::logs_read(root, level.as_deref(), limit))?;
            Ok(serde_json::to_value(result)?)
        }
        AppRequest::NetworkCheck => {
            let result = rt.block_on(runtime_api::network_check())?;
            Ok(serde_json::to_value(result)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(root: &Path, payload: Value) -> Value {
        let raw = handle_app_action(root, &payload.to_string());
        serde_json::from_str(&raw).unwrap()
    }

    #[test]
    fn dispatches_profile_settings_and_offline_runtime_actions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        let empty = call(root, json!({ "action": "profile_list" }));
        assert_eq!(empty["ok"], true);
        assert!(empty["activeId"].is_null());
        assert_eq!(empty["profiles"].as_array().unwrap().len(), 0);

        let yaml = "\
proxies:
  - { name: Node-1, type: ss, server: 198.51.100.1, port: 443, cipher: aes-128-gcm, password: secret }
proxy-groups:
  - { name: PROXY, type: select, proxies: [Node-1, DIRECT] }
rules:
  - DOMAIN,example.com,PROXY
  - MATCH,DIRECT
";
        let imported = call(
            root,
            json!({ "action": "profile_import_yaml", "name": "Test Sub", "yaml": yaml }),
        );
        assert_eq!(imported["ok"], true);
        let id = imported["id"].as_str().unwrap().to_owned();
        assert_eq!(imported["activeId"], id);

        let settings = call(root, json!({ "action": "settings_get" }));
        assert_eq!(settings["ok"], true);
        assert_eq!(settings["settings"]["mode"], "rule");

        let updated = call(
            root,
            json!({ "action": "settings_update", "patch": { "mode": "direct", "accentIndex": 2 } }),
        );
        assert_eq!(updated["ok"], true);
        assert_eq!(updated["settings"]["mode"], "direct");
        assert_eq!(updated["settings"]["accentIndex"], 2);
        assert_eq!(updated["appliedLive"], false);

        let proxies = call(root, json!({ "action": "proxies_list" }));
        assert_eq!(proxies["ok"], true);
        assert_eq!(proxies["live"], false);
        assert_eq!(proxies["mode"], "direct");
        assert_eq!(proxies["groups"][0]["name"], "PROXY");

        let rules = call(root, json!({ "action": "rules_list", "search": "example" }));
        assert_eq!(rules["ok"], true);
        assert_eq!(rules["total"], 1);

        let snap = call(root, json!({ "action": "runtime_snapshot" }));
        assert_eq!(snap["ok"], true);
        assert_eq!(snap["live"], false);
        assert_eq!(snap["activeProfileName"], "Test Sub");
        assert_eq!(snap["upSpeed"], 0);

        let logs = call(root, json!({ "action": "logs_read", "level": "info", "limit": 50 }));
        assert_eq!(logs["ok"], true);
        assert_eq!(logs["live"], false);

        let bad = call(root, json!({ "action": "unknown_action" }));
        assert_eq!(bad["ok"], false);
        assert!(bad["error"].as_str().is_some());
    }
}
