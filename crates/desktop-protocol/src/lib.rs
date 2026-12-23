//! Typed, renderer-independent desktop state and bounded private-pipe messages.
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    io::{self, Read, Write},
    rc::Rc,
};
pub mod models;

/// Cheap snapshots share text inside a process; the pipe carries owned UTF-8.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Text(std::sync::Arc<str>);
impl Text {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl std::ops::Deref for Text {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}
impl AsRef<str> for Text {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}
impl std::fmt::Display for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
impl From<String> for Text {
    fn from(value: String) -> Self {
        Self(value.into())
    }
}
impl From<&str> for Text {
    fn from(value: &str) -> Self {
        Self(value.into())
    }
}
impl From<std::sync::Arc<str>> for Text {
    fn from(value: std::sync::Arc<str>) -> Self {
        Self(value)
    }
}
impl PartialEq<&str> for Text {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}
impl PartialEq<str> for Text {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct List<T>(Rc<RefCell<Vec<T>>>);
impl<T> Default for List<T> {
    fn default() -> Self {
        Self(Rc::default())
    }
}
impl<T> From<Vec<T>> for List<T> {
    fn from(rows: Vec<T>) -> Self {
        Self(Rc::new(RefCell::new(rows)))
    }
}
impl<T: Clone> List<T> {
    pub fn row_count(&self) -> usize {
        self.0.borrow().len()
    }
    pub fn row_data(&self, index: usize) -> Option<T> {
        self.0.borrow().get(index).cloned()
    }
    pub fn rows(&self) -> Vec<T> {
        self.0.borrow().clone()
    }
    pub fn with_rows<R>(&self, operation: impl FnOnce(&[T]) -> R) -> R {
        operation(&self.0.borrow())
    }
    pub fn set_vec(&self, rows: Vec<T>) {
        *self.0.borrow_mut() = rows;
    }
}
include!(concat!(env!("OUT_DIR"), "/contract.rs"));

pub const PROTOCOL: u32 = 70;
pub const LIMIT: usize = 8 * 1024 * 1024;
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Size {
    pub width: f32,
    pub height: f32,
}
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ViewState {
    pub page: i32,
    pub scroll: [f32; 15],
    pub accent: Option<i32>,
    pub position: Option<(i32, i32)>,
    pub maximized: bool,
    pub fullscreen: bool,
    #[serde(default)]
    pub sidebar_collapsed: bool,
    #[serde(default)]
    pub nodes_list: bool,
    #[serde(default)]
    pub profiles_list: bool,
    #[serde(default)]
    pub profiles_density: u8,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Metrics {
    pub size: Size,
    pub available: Option<Size>,
    pub maximized: bool,
    pub minimized: bool,
    pub system_dark: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilePicker {
    Profile,
    Theme,
    OpenBackup,
    SaveBackup,
    SaveExport(String),
    Executable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupRemoteAction {
    Upload,
    Preview,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupSnippetService {
    Github,
    Gitee,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupRemoteTarget {
    WebDav {
        file: String,
        username: String,
        password: String,
    },
    Snippet {
        service: BackupSnippetService,
        object_id: String,
        token: String,
        passphrase: String,
    },
}
impl std::fmt::Debug for BackupRemoteTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WebDav { .. } => f.write_str("WebDav"),
            Self::Snippet { service, .. } => service.fmt(f),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRemoteRequest {
    pub action: BackupRemoteAction,
    pub target: BackupRemoteTarget,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WindowCommand {
    Show,
    Destroy,
    Minimize(bool),
    Maximize(bool),
    Focus,
    Resize(Size),
    MinSize(Option<Size>),
    FocusInput(String),
    PickFile {
        id: u64,
        kind: FilePicker,
    },
    Yaml {
        id: i32,
        result: Result<String, String>,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostPacket {
    Open {
        protocol: u32,
        version: String,
        language: String,
        id: u64,
        size: Size,
        visible: bool,
        hardware_acceleration: bool,
        view: Option<ViewState>,
        frame: Frame,
        view_ready: bool,
    },
    Frame {
        data: Frame,
        view_ready: bool,
        accepted: u64,
    },
    Command(WindowCommand),
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum UiEvent {
    Opened {
        protocol: u32,
        version: String,
        metrics: Metrics,
        preserve_native_state: bool,
    },
    Intent {
        revision: u64,
        intent: Intent,
        a: String,
        b: String,
        view: ViewState,
    },
    Geometry {
        metrics: Metrics,
        view: ViewState,
    },
    Rescaled,
    Focused,
    Close(ViewState),
    FilePicked {
        id: u64,
        result: Result<Option<std::path::PathBuf>, String>,
    },
    Yaml {
        id: i32,
        action: Option<String>,
    },
    BackupRemote(BackupRemoteRequest),
    RendererUnavailable(String),
    Error(String),
}
pub fn encode<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    let bytes = postcard::to_allocvec(value).map_err(io::Error::other)?;
    if bytes.len() > LIMIT {
        return Err(io::Error::other("Desktop pipe frame exceeds limit"));
    }
    Ok(bytes)
}
pub fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> io::Result<T> {
    if bytes.len() > LIMIT {
        return Err(io::Error::other("Desktop pipe frame exceeds limit"));
    }
    let (value, remaining) = postcard::take_from_bytes(bytes).map_err(io::Error::other)?;
    if !remaining.is_empty() {
        return Err(io::Error::other("Unexpected trailing desktop pipe data"));
    }
    Ok(value)
}
pub fn write_frame(writer: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > LIMIT {
        return Err(io::Error::other("Desktop pipe frame exceeds limit"));
    }
    writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
    writer.write_all(bytes)?;
    writer.flush()
}
pub fn read_frame(reader: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    loop {
        match reader.read(&mut length[..1]) {
            Ok(0) => return Ok(None),
            Ok(1) => break,
            Ok(_) => unreachable!(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    reader.read_exact(&mut length[1..])?;
    let length = u32::from_le_bytes(length) as usize;
    if length > LIMIT {
        return Err(io::Error::other("Desktop pipe frame exceeds limit"));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_backup_submission_is_typed_and_redacts_credentials_in_debug() {
        let request = BackupRemoteRequest {
            action: BackupRemoteAction::Preview,
            target: BackupRemoteTarget::Snippet {
                service: BackupSnippetService::Gitee,
                object_id: "fixture123".into(),
                token: "test-only-token".into(),
                passphrase: "test-only-passphrase".into(),
            },
        };
        let event = UiEvent::BackupRemote(request.clone());
        let debug = format!("{event:?}");
        assert!(!debug.contains("test-only"));
        assert!(debug.contains("Gitee"));
        let encoded = encode(&event).unwrap();
        let UiEvent::BackupRemote(decoded) = decode(&encoded).unwrap() else {
            panic!("remote submission must use a dedicated event");
        };
        assert_eq!(decoded, request);
    }
    #[test]
    fn hardware_acceleration_open_and_unavailable_event_round_trip() {
        let frame = Frame {
            hardware_acceleration: true,
            ..Default::default()
        };
        let open = HostPacket::Open {
            protocol: PROTOCOL,
            version: "0.7.6".into(),
            language: "zh-CN".into(),
            id: 42,
            size: Size {
                width: 950.0,
                height: 700.0,
            },
            visible: true,
            hardware_acceleration: true,
            view: Some(ViewState::default()),
            frame,
            view_ready: true,
        };
        let decoded: HostPacket = decode(&encode(&open).unwrap()).unwrap();
        match decoded {
            HostPacket::Open {
                id,
                hardware_acceleration,
                frame,
                ..
            } => {
                assert_eq!(id, 42);
                assert!(hardware_acceleration);
                assert!(frame.hardware_acceleration);
            }
            _ => panic!("expected HostPacket::Open"),
        }
        let unavailable = UiEvent::RendererUnavailable("OpenGL 2.0 required".into());
        let decoded: UiEvent = decode(&encode(&unavailable).unwrap()).unwrap();
        match decoded {
            UiEvent::RendererUnavailable(reason) => assert_eq!(reason, "OpenGL 2.0 required"),
            _ => panic!("expected UiEvent::RendererUnavailable"),
        }
    }
    #[test]
    fn dns_quick_toggles_frame_and_intents_round_trip() {
        let frame = Frame {
            dns_mode: "真实 IP（推荐）".into(),
            dns_mode_options: vec!["真实 IP（推荐）".into(), "Fake-IP".into()].into(),
            dns_mode_hint: "所有域名返回真实公网 IP".into(),
            dns_anti_pollution: true,
            fake_ip_exclude_cn: true,
            fake_ip_exclude_private: true,
            application_proxy_mode: "whitelist".into(),
            application_proxy_mode_label: "白名单模式".into(),
            application_proxy_mode_hint: "仅列表中的应用允许走代理".into(),
            application_proxy_mode_options: vec![
                "关闭".into(),
                "白名单模式".into(),
                "黑名单模式".into(),
                "自定义规则".into(),
            ]
            .into(),
            application_proxy_mode_values: vec![
                "off".into(),
                "whitelist".into(),
                "blacklist".into(),
                "rules".into(),
            ]
            .into(),
            ..Default::default()
        };
        let open = HostPacket::Open {
            protocol: PROTOCOL,
            version: "0.7.6".into(),
            language: "zh-CN".into(),
            id: 43,
            size: Size {
                width: 950.0,
                height: 700.0,
            },
            visible: true,
            hardware_acceleration: false,
            view: Some(ViewState::default()),
            frame,
            view_ready: true,
        };
        let HostPacket::Open { frame, .. } = decode(&encode(&open).unwrap()).unwrap() else {
            panic!("expected HostPacket::Open");
        };
        assert_eq!(frame.dns_mode, "真实 IP（推荐）");
        assert_eq!(frame.dns_mode_options.row_count(), 2);
        assert_eq!(frame.dns_mode_hint, "所有域名返回真实公网 IP");
        assert!(frame.dns_anti_pollution);
        assert!(frame.fake_ip_exclude_cn);
        assert!(frame.fake_ip_exclude_private);
        assert_eq!(frame.application_proxy_mode, "whitelist");
        assert_eq!(frame.application_proxy_mode_label, "白名单模式");
        assert_eq!(
            frame.application_proxy_mode_hint,
            "仅列表中的应用允许走代理"
        );
        assert_eq!(frame.application_proxy_mode_options.row_count(), 4);
        assert_eq!(frame.application_proxy_mode_values.row_count(), 4);
        for intent in [
            Intent::DnsMode,
            Intent::DnsAntiPollution,
            Intent::FakeIpExcludeCn,
            Intent::FakeIpExcludePrivate,
            Intent::ApplicationProxyMode,
        ] {
            let event = UiEvent::Intent {
                revision: 1,
                intent,
                a: "true".into(),
                b: String::new(),
                view: ViewState::default(),
            };
            let UiEvent::Intent {
                intent: decoded, ..
            } = decode(&encode(&event).unwrap()).unwrap()
            else {
                panic!("expected UiEvent::Intent");
            };
            assert_eq!(decoded, intent);
        }
    }
    #[test]
    fn view_state_round_trip_preserves_page_view_choices() {
        let state = ViewState {
            nodes_list: true,
            profiles_list: true,
            profiles_density: 2,
            sidebar_collapsed: true,
            ..Default::default()
        };
        let UiEvent::Close(decoded) = decode(&encode(&UiEvent::Close(state)).unwrap()).unwrap()
        else {
            panic!("wrong packet")
        };
        assert!(decoded.nodes_list);
        assert!(decoded.profiles_list);
        assert_eq!(decoded.profiles_density, 2);
        assert!(decoded.sidebar_collapsed);
    }
    #[test]
    fn framed_pipe_preserves_unicode_and_message_boundaries_and_detects_truncation() {
        let event = UiEvent::Intent {
            revision: 37,
            intent: Intent::ProfileName,
            a: "德国节点\n\"draft\"".into(),
            b: String::new(),
            view: ViewState::default(),
        };
        let bytes = encode(&event).unwrap();
        let mut stream = Vec::new();
        write_frame(&mut stream, &bytes).unwrap();
        write_frame(&mut stream, b"{}").unwrap();
        let mut input = stream.as_slice();
        let UiEvent::Intent { revision, a, .. } =
            decode(&read_frame(&mut input).unwrap().unwrap()).unwrap()
        else {
            panic!("wrong packet")
        };
        assert_eq!(revision, 37);
        assert_eq!(a, "德国节点\n\"draft\"");
        assert_eq!(read_frame(&mut input).unwrap(), Some(b"{}".to_vec()));
        assert_eq!(read_frame(&mut input).unwrap(), None);
        for mut truncated in [&stream[..2], &stream[..bytes.len() + 3]] {
            assert_eq!(
                read_frame(&mut truncated).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        let length = ((LIMIT + 1) as u32).to_le_bytes();
        assert!(read_frame(&mut length.as_slice()).is_err());
        assert!(write_frame(&mut Vec::new(), &vec![0; LIMIT + 1]).is_err());
    }
    #[test]
    fn production_contract_round_trip_carries_lists_flags_and_drafts() {
        let data = UiData::default();
        let mut models = models::ViewModels::default();
        models.attach(&data);
        data.set_edit_name("未保存订阅".into());
        data.set_rule_payload("google.com".into());
        let application = ApplicationRuleItem {
            path: r"C:\应用 A, Suite\browser.exe".into(),
            name: "browser.exe".into(),
            match_scope: r"C:\应用 A, Suite\**\browser.exe".into(),
            match_mode: 1,
            match_mode_label: "目录内同名".into(),
            match_directory: r"C:\应用 A, Suite".into(),
            can_parent_dir: false,
            can_reset_dir: false,
            target_label: "组 · 线路".into(),
            reject_missing: true,
            group_id: "grp-1".into(),
            group_name: "AI 工具".into(),
            target_missing: false,
            passthrough: false,
            show_missing: true,
            target_index: 3,
            target_category: 1,
            route_mode: 1,
            route_mode_label: "强制出口".into(),
            show_route_mode: true,
            custom_rule_count: 1,
            custom_rules: vec![AppCustomRuleItem {
                index: 0,
                kind: "DOMAIN".into(),
                value: "play.googleapis.com".into(),
                target_label: "直连".into(),
                target_missing: false,
                target_proxy_name: "Proxy".into(),
                target_delay: "42 ms".into(),
                target_delay_tone: 1,
                target_testing: false,
                target_testable: true,
            }]
            .into(),
            target_proxy_name: "peko-sub-12345678-HK-01".into(),
            target_delay: "35 ms".into(),
            target_delay_tone: 1,
            target_testing: false,
            target_testable: true,
        };
        data.set_application_rules_rows(vec![application.clone()].into());
        data.set_application_rules_target_groups(
            vec![TargetCategoryItem {
                key: "sub:sec1".into(),
                label: "备用订阅".into(),
                count: "1".into(),
                items: vec![TargetOptionItem {
                    index: 3,
                    label: "超长节点名 HK-IPLC-01".into(),
                    badge: "节点".into(),
                    full_label: "备用订阅 · 节点 · 超长节点名 HK-IPLC-01".into(),
                    proxy_name: "peko-sub-12345678-HK-IPLC-01".into(),
                    delay: "58 ms".into(),
                    delay_tone: 1,
                    testing: false,
                    testable: true,
                }]
                .into(),
                testable: true,
                testing: false,
            }]
            .into(),
        );
        data.set_application_rules_can_test(true);
        data.set_application_rules_testing(false);
        data.set_application_rules_default_target_proxy_name("Proxy".into());
        data.set_application_rules_default_target_delay("28 ms".into());
        data.set_application_rules_default_target_delay_tone(1);
        data.set_application_rules_default_target_testing(false);
        data.set_application_rules_default_target_testable(true);
        data.set_application_rules_default_target_index(0);
        data.set_application_rules_default_target_category(0);
        data.set_application_rules_combined_hint("combined".into());
        data.set_traffic_detail_rule_selected_category(0);
        data.set_traffic_detail_verdict("代理 / 直连".into());
        data.set_traffic_detail_verdict_tone(2);
        data.set_traffic_detail_proxy("152 MiB".into());
        data.set_traffic_detail_direct("32 MiB".into());
        data.set_traffic_detail_proxy_fraction(0.826);
        data.set_traffic_detail_primary(
            vec![TrafficDetailItem {
                dimension: "host".into(),
                key: "googleapis.com".into(),
                label: "googleapis.com".into(),
                subtitle: "🇺🇸 美国专线 01".into(),
                verdict_label: "代理".into(),
                verdict_tone: 0,
                total_text: "152 MiB".into(),
                share_text: "82.6%".into(),
                share_fraction: 0.826,
                connections_text: "96 次".into(),
            }]
            .into(),
        );
        data.set_application_rules_match_modes(
            vec!["精确路径".into(), "目录内同名".into(), "仅按进程名".into()].into(),
        );
        data.set_application_rules_dirty(true);
        data.set_application_rules_target_context("37".into());
        data.set_application_rules_default_target_label("订阅 · 备用".into());
        data.set_application_rules_default_reject_missing(false);
        data.set_application_rules_default_show_missing(true);
        data.set_application_rules_applied("confirmed-revision".into());
        data.set_application_rules_route_modes(
            vec!["遵循规则（推荐）".into(), "强制出口".into()].into(),
        );
        data.set_application_rules_default_route_mode(1);
        data.set_application_rules_default_route_mode_label("强制出口".into());
        data.set_application_rules_default_show_route_mode(true);
        data.set_application_rules_custom_rule_kinds(
            vec!["DOMAIN".into(), "IP-CIDR".into()].into(),
        );
        data.set_application_rules_custom_rule_kind_index(1);
        data.set_application_rules_custom_rule_kind_label("IP-CIDR".into());
        data.set_application_rules_custom_rule_value("1.1.1.1/32".into());
        data.set_application_rules_custom_rule_target_index(2);
        data.set_application_rules_custom_rule_target_category(0);
        data.set_application_rules_custom_rule_target_label("拦截".into());
        data.set_traffic_detail_rule_route_mode(1);
        data.set_traffic_detail_rule_route_mode_label("强制出口".into());
        data.set_traffic_detail_rule_show_route_mode(true);
        data.set_focus_target("profile-name".into());
        data.set_focus_revision(7);
        data.set_fake_ip_exclusions(
            vec![FakeIpExclusionItem {
                domain: "localhost".into(),
                source: "用户自定义、DNS 覆盖".into(),
            }]
            .into(),
        );
        data.set_fake_ip_removed_defaults(2);
        data.set_auto_switch_policy_options(
            vec![
                "均衡（推荐）".into(),
                "稳健（少切换）".into(),
                "灵敏（并发抢跑）".into(),
                "传统（仅测速）".into(),
            ]
            .into(),
        );
        data.set_auto_switch_policy("稳健（少切换）".into());
        data.set_auto_switch_policy_hint("尽量减少主动切线".into());
        data.set_group_auto_switch_policy_options(
            vec![
                "跟随全局（稳健）".into(),
                "均衡（推荐）".into(),
                "稳健（少切换）".into(),
                "灵敏（并发抢跑）".into(),
                "传统（仅测速）".into(),
            ]
            .into(),
        );
        data.set_group_auto_switch_policy_ids(
            vec![
                "".into(),
                "balanced".into(),
                "conservative".into(),
                "sensitive".into(),
                "classic".into(),
            ]
            .into(),
        );
        data.set_proxy_system(true);
        data.set_proxy_tun(true);
        data.set_proxy_pac(false);
        data.set_connection_recording(true);
        data.set_connection_view(2);
        data.set_connection_detail_recorded(true);
        data.set_connection_records(
            vec![ConnectionRecordItem {
                id: "recorded-request".into(),
                policy: "Proxy group".into(),
                outbound: "节点 A".into(),
                process: "/usr/bin/curl".into(),
                app_name: "curl".into(),
                ..Default::default()
            }]
            .into(),
        );
        models.logs.set_vec(vec![LogItem {
            message: "完整日志".into(),
            original: "原始日志".into(),
            ..Default::default()
        }]);
        data.set_site_exit_flag("🇩🇪".into());
        data.set_node("🚀 🇯🇵 日本 01".into());
        models.set_groups(vec![(
            GroupItem {
                id: "Proxy".into(),
                current: "🚀 🇯🇵 日本 01".into(),
                switch_policy_available: true,
                switch_policy: "conservative".into(),
                switch_policy_label: "稳健".into(),
                ..Default::default()
            },
            vec![NodePair {
                left: NodeItem {
                    name: "🇺🇸 美国 01".into(),
                    valid: true,
                    ..Default::default()
                },
                ..Default::default()
            }],
        )]);
        data.set_import_mode("plugin".into());
        data.set_core_starting(true);
        data.set_core_reloading(true);
        data.set_working_action("activate:sub-plugin".into());
        data.set_subscription_busy(true);
        data.set_subscription_updating_id("sub-plugin".into());
        data.set_backup_action("upload".into());
        data.set_pac_action("save".into());
        data.set_edit_is_plugin(true);
        data.set_notice_reauth_profile("sub-plugin".into());
        data.set_notice_update_actions(true);
        data.set_profiles(
            vec![ProfileItem {
                id: "sub-plugin".into(),
                name: "Nextin".into(),
                source: "plugin://ive4.nextin".into(),
                plugin: true,
                plugin_label: "ive4.nextin".into(),
                ..Default::default()
            }]
            .into(),
        );
        let plugin_field = PluginFieldItem {
            key: "import_mode".into(),
            label: "导入方式".into(),
            kind: "select".into(),
            required: true,
            placeholder: String::new().into(),
            description: "选择导入模式".into(),
            advanced: false,
            visible: true,
            initial_value: "panel_login".into(),
            checked: false,
            selected_value: "panel_login".into(),
            selected_label: "面板账号密码登录".into(),
            option_values: vec!["panel_login".into(), "panel_token".into()].into(),
            option_labels: vec!["面板账号密码登录".into(), "面板 Auth Token".into()].into(),
            has_saved_secret: false,
            clear_secret: false,
            reset_revision: 3,
        };
        data.set_import_plugin_fields(vec![plugin_field.clone()].into());
        let packet = HostPacket::Frame {
            data: data.snapshot(),
            view_ready: true,
            accepted: 8,
        };
        let HostPacket::Frame {
            data: decoded,
            accepted,
            ..
        } = decode(&encode(&packet).unwrap()).unwrap()
        else {
            panic!("wrong packet")
        };
        assert_eq!(accepted, 8);
        assert_eq!(decoded.edit_name, "未保存订阅");
        assert_eq!(decoded.rule_payload, "google.com");
        assert_eq!(
            decoded.application_rules_rows.row_data(0),
            Some(application)
        );
        assert_eq!(decoded.application_rules_match_modes.row_count(), 3);
        for intent in [
            Intent::ApplicationRulesMatchMode,
            Intent::ApplicationRulesMatchDir,
            Intent::ApplicationRulesRouteMode,
            Intent::ApplicationRulesDefaultRouteMode,
            Intent::ApplicationRulesGroupRouteMode,
            Intent::ApplicationRulesCustomRuleKind,
            Intent::ApplicationRulesCustomRuleValue,
            Intent::ApplicationRulesCustomRuleTarget,
            Intent::ApplicationRulesCustomRuleAdd,
            Intent::ApplicationRulesCustomRuleRemove,
            Intent::ApplicationRulesTestNodes,
            Intent::TrafficDetailRuleRouteMode,
            Intent::TrafficDetailHostRule,
        ] {
            let encoded = encode(&UiEvent::Intent {
                revision: 8,
                intent,
                a: r"C:\应用 A, Suite\browser.exe".into(),
                b: "1".into(),
                view: ViewState::default(),
            })
            .unwrap();
            let UiEvent::Intent {
                intent: decoded_intent,
                ..
            } = decode(&encoded).unwrap()
            else {
                panic!("wrong packet")
            };
            assert_eq!(decoded_intent, intent);
        }
        assert!(decoded.application_rules_dirty);
        assert_eq!(decoded.application_rules_target_context, "37");
        assert_eq!(decoded.application_rules_default_target_index, 0);
        assert_eq!(decoded.application_rules_default_target_category, 0);
        assert_eq!(decoded.application_rules_combined_hint, "combined");
        assert_eq!(decoded.traffic_detail_rule_selected_category, 0);
        assert_eq!(decoded.traffic_detail_verdict, "代理 / 直连");
        assert_eq!(decoded.traffic_detail_verdict_tone, 2);
        assert_eq!(decoded.traffic_detail_proxy, "152 MiB");
        assert_eq!(decoded.traffic_detail_direct, "32 MiB");
        assert!((decoded.traffic_detail_proxy_fraction - 0.826).abs() < 0.0001);
        let detail_item = decoded.traffic_detail_primary.row_data(0).unwrap();
        assert_eq!(detail_item.verdict_label, "代理");
        assert_eq!(detail_item.verdict_tone, 0);
        assert_eq!(decoded.application_rules_target_groups.row_count(), 1);
        assert_eq!(
            decoded
                .application_rules_target_groups
                .row_data(0)
                .unwrap()
                .items
                .row_data(0)
                .unwrap()
                .label,
            "超长节点名 HK-IPLC-01"
        );
        let target_group = decoded.application_rules_target_groups.row_data(0).unwrap();
        assert!(target_group.testable);
        assert!(!target_group.testing);
        let target_item = target_group.items.row_data(0).unwrap();
        assert_eq!(target_item.proxy_name, "peko-sub-12345678-HK-IPLC-01");
        assert_eq!(target_item.delay, "58 ms");
        assert_eq!(target_item.delay_tone, 1);
        assert!(!target_item.testing);
        assert!(target_item.testable);
        assert!(decoded.application_rules_can_test);
        assert!(!decoded.application_rules_testing);
        assert_eq!(decoded.application_rules_default_target_proxy_name, "Proxy");
        assert_eq!(decoded.application_rules_default_target_delay, "28 ms");
        assert_eq!(decoded.application_rules_default_target_delay_tone, 1);
        assert!(!decoded.application_rules_default_target_testing);
        assert!(decoded.application_rules_default_target_testable);
        assert_eq!(
            decoded.application_rules_default_target_label,
            "订阅 · 备用"
        );
        assert!(!decoded.application_rules_default_reject_missing);
        assert!(decoded.application_rules_default_show_missing);
        assert_eq!(decoded.application_rules_applied, "confirmed-revision");
        assert_eq!(decoded.application_rules_route_modes.row_count(), 2);
        assert_eq!(decoded.application_rules_default_route_mode, 1);
        assert_eq!(
            decoded.application_rules_default_route_mode_label,
            "强制出口"
        );
        assert!(decoded.application_rules_default_show_route_mode);
        assert_eq!(decoded.application_rules_custom_rule_kinds.row_count(), 2);
        assert_eq!(decoded.application_rules_custom_rule_kind_index, 1);
        assert_eq!(decoded.application_rules_custom_rule_kind_label, "IP-CIDR");
        assert_eq!(decoded.application_rules_custom_rule_value, "1.1.1.1/32");
        assert_eq!(decoded.application_rules_custom_rule_target_index, 2);
        assert_eq!(decoded.application_rules_custom_rule_target_category, 0);
        assert_eq!(decoded.application_rules_custom_rule_target_label, "拦截");
        assert_eq!(decoded.traffic_detail_rule_route_mode, 1);
        assert_eq!(decoded.traffic_detail_rule_route_mode_label, "强制出口");
        assert!(decoded.traffic_detail_rule_show_route_mode);
        assert_eq!(decoded.focus_target, "profile-name");
        assert_eq!(decoded.focus_revision, 7);
        assert_eq!(decoded.site_exit_flag, "🇩🇪");
        assert_eq!(decoded.node, "🚀 🇯🇵 日本 01");
        let group = decoded.groups.row_data(0).unwrap();
        assert_eq!(group.current, "🚀 🇯🇵 日本 01");
        assert!(group.switch_policy_available);
        assert_eq!(group.switch_policy, "conservative");
        assert_eq!(group.switch_policy_label, "稳健");
        let node = group.nodes.row_data(0).unwrap().left;
        assert_eq!(node.name, "🇺🇸 美国 01");
        assert_eq!(decoded.logs.row_data(0).unwrap().message, "完整日志");
        assert_eq!(decoded.logs.row_data(0).unwrap().original, "原始日志");
        let exclusion = decoded.fake_ip_exclusions.row_data(0).unwrap();
        assert_eq!(exclusion.domain, "localhost");
        assert_eq!(exclusion.source, "用户自定义、DNS 覆盖");
        assert_eq!(decoded.fake_ip_removed_defaults, 2);
        assert_eq!(decoded.auto_switch_policy_options.row_count(), 4);
        assert_eq!(decoded.auto_switch_policy, "稳健（少切换）");
        assert_eq!(decoded.auto_switch_policy_hint, "尽量减少主动切线");
        assert_eq!(decoded.group_auto_switch_policy_options.row_count(), 5);
        assert_eq!(decoded.group_auto_switch_policy_ids.row_count(), 5);
        for intent in [
            Intent::StartCore,
            Intent::StopCore,
            Intent::AutoSwitchPolicy,
            Intent::GroupAutoSwitchPolicy,
        ] {
            let encoded = encode(&UiEvent::Intent {
                revision: 8,
                intent,
                a: "vless".into(),
                b: "up".into(),
                view: ViewState::default(),
            })
            .unwrap();
            let UiEvent::Intent {
                intent: decoded_intent,
                ..
            } = decode(&encoded).unwrap()
            else {
                panic!("wrong packet")
            };
            assert_eq!(decoded_intent, intent);
        }
        assert!(decoded.proxy_system);
        assert!(decoded.proxy_tun);
        assert!(!decoded.proxy_pac);
        assert!(decoded.connection_recording);
        assert_eq!(decoded.connection_view, 2);
        assert!(decoded.connection_detail_recorded);
        let record = decoded.connection_records.row_data(0).unwrap();
        assert_eq!(record.id, "recorded-request");
        assert_eq!(record.policy, "Proxy group");
        assert_eq!(record.outbound, "节点 A");
        assert_eq!(decoded.import_mode, "plugin");
        assert!(decoded.core_starting);
        assert!(decoded.core_reloading);
        assert_eq!(decoded.working_action, "activate:sub-plugin");
        assert!(decoded.subscription_busy);
        assert_eq!(decoded.subscription_updating_id, "sub-plugin");
        assert_eq!(decoded.backup_action, "upload");
        assert_eq!(decoded.pac_action, "save");
        assert!(decoded.edit_is_plugin);
        assert_eq!(decoded.notice_reauth_profile, "sub-plugin");
        assert!(decoded.notice_update_actions);
        let profile = decoded.profiles.row_data(0).unwrap();
        assert!(profile.plugin);
        assert_eq!(profile.plugin_label, "ive4.nextin");
        let decoded_field = decoded.import_plugin_fields.row_data(0).unwrap();
        assert_eq!(decoded_field, plugin_field);
        for intent in [
            Intent::ImportMode,
            Intent::ImportPluginSelect,
            Intent::ImportPluginInput,
            Intent::ImportPluginField,
            Intent::ImportPluginClearSecret,
            Intent::ImportPluginReauth,
            Intent::RoutingPipelineOrder,
        ] {
            let encoded = encode(&UiEvent::Intent {
                revision: 8,
                intent,
                a: "import_mode".into(),
                b: "panel_token".into(),
                view: ViewState::default(),
            })
            .unwrap();
            let UiEvent::Intent {
                intent: decoded_intent,
                ..
            } = decode(&encoded).unwrap()
            else {
                panic!("wrong packet")
            };
            assert_eq!(decoded_intent, intent);
        }
    }
    #[test]
    fn executable_picker_round_trip_preserves_native_prompt_and_selected_path() {
        let command = HostPacket::Command(WindowCommand::PickFile {
            id: 37,
            kind: FilePicker::Executable,
        });
        let HostPacket::Command(WindowCommand::PickFile { id, kind }) =
            decode(&encode(&command).unwrap()).unwrap()
        else {
            panic!("wrong packet")
        };
        assert_eq!(id, 37);
        assert_eq!(kind, FilePicker::Executable);

        let path = std::path::PathBuf::from("/Applications/会话.app/Contents/MacOS/会话");
        let event = UiEvent::FilePicked {
            id,
            result: Ok(Some(path.clone())),
        };
        let UiEvent::FilePicked { id, result } = decode(&encode(&event).unwrap()).unwrap() else {
            panic!("wrong packet")
        };
        assert_eq!(id, 37);
        assert_eq!(result.unwrap(), Some(path));
    }
    #[test]
    fn application_capture_frame_and_intents_round_trip() {
        let data = UiData::default();
        let models = models::ViewModels::default();
        models.attach(&data);
        data.set_application_capture_summary("Stopped · 2 saved apps".into());
        data.set_application_capture_mode_options(
            vec!["All apps".into(), "Selected only".into()].into(),
        );
        data.set_application_capture_mode_values(vec!["all".into(), "only".into()].into());
        data.set_application_capture_mode_label("Selected only".into());
        data.set_application_capture_mode_needs_apps(true);
        data.set_application_capture_status_text("Unqualified platform candidate".into());
        data.set_application_capture_applied("Selected only (1)".into());
        data.set_application_capture_query("browser".into());
        let item = ApplicationCaptureItem {
            name: "browser.exe".into(),
            id: r"C:\Apps\browser.exe".into(),
        };
        data.set_application_capture_rows(vec![item.clone()].into());
        data.set_application_capture_writable(true);
        data.set_application_capture_can_add(true);
        data.set_application_capture_busy(false);
        data.set_application_capture_dirty(true);

        let packet = HostPacket::Frame {
            data: data.snapshot(),
            view_ready: true,
            accepted: 9,
        };
        let HostPacket::Frame { data: decoded, .. } = decode(&encode(&packet).unwrap()).unwrap()
        else {
            panic!("wrong packet")
        };
        assert_eq!(
            decoded.application_capture_summary,
            "Stopped · 2 saved apps"
        );
        assert_eq!(decoded.application_capture_mode_label, "Selected only");
        assert!(decoded.application_capture_mode_needs_apps);
        assert_eq!(decoded.application_capture_applied, "Selected only (1)");
        assert_eq!(decoded.application_capture_rows.row_data(0), Some(item));
        assert!(decoded.application_capture_writable);
        assert!(decoded.application_capture_can_add);
        assert!(decoded.application_capture_dirty);

        for intent in [
            Intent::ApplicationCaptureOpen,
            Intent::ApplicationCaptureMode,
            Intent::ApplicationCaptureSearch,
            Intent::ApplicationCapturePick,
            Intent::ApplicationCaptureRemove,
            Intent::ApplicationCaptureRevert,
            Intent::ApplicationCaptureRefresh,
        ] {
            let encoded = encode(&UiEvent::Intent {
                revision: 9,
                intent,
                a: "only".into(),
                b: String::new(),
                view: ViewState::default(),
            })
            .unwrap();
            let UiEvent::Intent {
                revision,
                intent: decoded_intent,
                a,
                ..
            } = decode(&encoded).unwrap()
            else {
                panic!("wrong packet")
            };
            assert_eq!(revision, 9);
            assert_eq!(decoded_intent, intent);
            assert_eq!(a, "only");
        }

        data.set_browser_ext_busy(true);
        data.set_browser_ext_installed(true);
        data.set_browser_ext_guide_open(true);
        data.set_browser_ext_repo_url("https://github.com/Ive4/Peko-Chrome-Plugin".into());
        data.set_browser_ext_feedback("Opened Google Chrome".into());
        data.set_browser_ext_error(false);
        let packet = HostPacket::Frame {
            data: data.snapshot(),
            view_ready: true,
            accepted: 10,
        };
        let HostPacket::Frame { data: decoded, .. } = decode(&encode(&packet).unwrap()).unwrap()
        else {
            panic!("wrong packet")
        };
        assert!(decoded.browser_ext_busy);
        assert!(decoded.browser_ext_installed);
        assert!(decoded.browser_ext_guide_open);
        assert_eq!(
            decoded.browser_ext_repo_url,
            "https://github.com/Ive4/Peko-Chrome-Plugin"
        );
        assert_eq!(decoded.browser_ext_feedback, "Opened Google Chrome");
        assert!(!decoded.browser_ext_error);

        for intent in [
            Intent::BrowserExtensionStatus,
            Intent::BrowserExtensionInstall,
            Intent::BrowserExtensionUninstall,
            Intent::BrowserExtensionOpenRepo,
            Intent::PluginSource,
            Intent::PluginFilter,
            Intent::PluginAction,
            Intent::PluginSwitchRef,
            Intent::TraySpeedHideIcon,
            Intent::PluginTab,
            Intent::PluginSearch,
            Intent::PluginStoreRefresh,
            Intent::PluginStoreSourceInput,
            Intent::PluginStoreSourceAdd,
            Intent::PluginStoreSourceRemove,
        ] {
            let encoded = encode(&UiEvent::Intent {
                revision: 10,
                intent,
                a: String::new(),
                b: String::new(),
                view: ViewState::default(),
            })
            .unwrap();
            let UiEvent::Intent {
                revision,
                intent: decoded_intent,
                ..
            } = decode(&encoded).unwrap()
            else {
                panic!("wrong packet")
            };
            assert_eq!(revision, 10);
            assert_eq!(decoded_intent, intent);
        }

        let managed_plugin = ManagedPluginItem {
            id: "peko.chrome-extension".into(),
            kind: "browser_extension".into(),
            kind_label: "Browser Extension".into(),
            name: "Peko Companion".into(),
            version: "1.0.0".into(),
            description: "Companion".into(),
            installed: true,
            builtin: true,
            active: true,
            before_activate: false,
            status_label: "Installed".into(),
            status_tone: 1,
            source_label: "Ive4/Peko-Chrome-Plugin".into(),
            repo_url: "https://github.com/Ive4/Peko-Chrome-Plugin".into(),
            install_path: "/tmp/plugins/browser-extensions/peko.chrome-extension".into(),
            storage_summary: "12 files · 42 KiB · no .git".into(),
            git_managed: true,
            track_label: "Latest".into(),
            current_ref: "v1.0.0".into(),
            latest_ref: "v1.1.0".into(),
            update_available: true,
            busy: false,
            bridge_ready: true,
            detail: "Ive4/Peko-Chrome-Plugin · v1.0.0".into(),
            ref_values: vec!["latest".into(), "tag:v1.0.0".into()].into(),
            ref_options: vec!["Auto Latest".into(), "Tag v1.0.0".into()].into(),
            selected_ref_label: "Auto Latest".into(),
            in_store: true,
            author: "Ive4".into(),
            tags: "browser, chrome".into(),
            store_source: "Ive4/Clash-Plugins".into(),
            official: true,
            homepage: "https://github.com/Ive4/Peko-Chrome-Plugin".into(),
            catalog_version: "1.0.0".into(),
        };
        data.set_tray_speed_hide_icon(true);
        data.set_tray_speed_hide_icon_supported(true);
        data.set_scroll_plugins(-42.0);
        data.set_browser_ext_local_path("/tmp/ext".into());
        data.set_browser_ext_version("1.0.0".into());
        data.set_managed_plugins(vec![managed_plugin.clone()].into());
        data.set_plugins_tab("store".into());
        data.set_plugins_search("chrome".into());
        data.set_plugins_source_input("Ive4/Peko-Chrome-Plugin".into());
        data.set_plugins_filter("browser_extension".into());
        data.set_plugins_busy(false);
        data.set_plugins_checking(true);
        data.set_plugins_store_busy(true);
        data.set_plugins_store_error(String::new().into());
        data.set_plugins_store_status("Store refreshed".into());
        data.set_plugins_store_source_input("owner/store".into());
        data.set_plugins_store_sources(vec!["Ive4/Clash-Plugins".into()].into());
        data.set_plugins_store_updated_at("12-18 09:30".into());
        data.set_plugins_store_count(2);
        data.set_plugins_error(String::new().into());
        data.set_plugins_status("Checked".into());
        data.set_plugins_update_count("1".into());
        data.set_plugins_total_count(1);
        data.set_plugins_installed_count(1);
        data.set_routing_pipeline_order("app_default_before_global_site".into());
        data.set_routing_pipeline_order_label("App default before global site".into());
        data.set_routing_pipeline_order_options(
            vec![
                "Default (site before app default)".into(),
                "App default before global site".into(),
            ]
            .into(),
        );
        data.set_routing_pipeline_order_values(
            vec!["default".into(), "app_default_before_global_site".into()].into(),
        );
        data.set_routing_pipeline_blocks(
            vec![
                "1. Pinned override · 1 enabled".into(),
                "2. App site rules · 2 enabled".into(),
            ]
            .into(),
        );
        data.set_routing_pipeline_ingress_summary("TUN ingress only".into());
        let packet = HostPacket::Frame {
            data: data.snapshot(),
            view_ready: true,
            accepted: 11,
        };
        let HostPacket::Frame { data: decoded, .. } = decode(&encode(&packet).unwrap()).unwrap()
        else {
            panic!("wrong packet")
        };
        assert_eq!(
            decoded.routing_pipeline_order,
            "app_default_before_global_site"
        );
        assert_eq!(
            decoded.routing_pipeline_order_label,
            "App default before global site"
        );
        assert_eq!(decoded.routing_pipeline_order_options.row_count(), 2);
        assert_eq!(decoded.routing_pipeline_order_values.row_count(), 2);
        assert_eq!(decoded.routing_pipeline_blocks.row_count(), 2);
        assert_eq!(
            decoded.routing_pipeline_blocks.row_data(0).unwrap(),
            "1. Pinned override · 1 enabled"
        );
        assert_eq!(decoded.routing_pipeline_ingress_summary, "TUN ingress only");
        assert!(decoded.tray_speed_hide_icon);
        assert!(decoded.tray_speed_hide_icon_supported);
        assert_eq!(decoded.scroll_plugins, -42.0);
        assert_eq!(decoded.browser_ext_local_path, "/tmp/ext");
        assert_eq!(decoded.browser_ext_version, "1.0.0");
        assert_eq!(decoded.plugins_tab, "store");
        assert_eq!(decoded.plugins_search, "chrome");
        assert!(decoded.plugins_store_busy);
        assert_eq!(decoded.plugins_store_status, "Store refreshed");
        assert_eq!(decoded.plugins_store_source_input, "owner/store");
        assert_eq!(decoded.plugins_store_count, 2);
        assert_eq!(decoded.plugins_source_input, "Ive4/Peko-Chrome-Plugin");
        assert_eq!(decoded.plugins_filter, "browser_extension");
        assert!(decoded.plugins_checking);
        assert_eq!(decoded.plugins_update_count, "1");
        assert_eq!(decoded.plugins_total_count, 1);
        assert_eq!(decoded.plugins_installed_count, 1);
        assert_eq!(decoded.managed_plugins.row_data(0).unwrap(), managed_plugin);
    }
    #[test]
    fn file_picker_round_trip_distinguishes_save_from_import() {
        for kind in [
            FilePicker::Profile,
            FilePicker::Theme,
            FilePicker::SaveExport("诊断 1.json".into()),
        ] {
            let packet = HostPacket::Command(WindowCommand::PickFile {
                id: 7,
                kind: kind.clone(),
            });
            let HostPacket::Command(WindowCommand::PickFile {
                id: 7,
                kind: actual,
            }) = decode(&encode(&packet).unwrap()).unwrap()
            else {
                panic!("wrong picker")
            };
            assert_eq!(kind, actual);
        }
    }
    #[test]
    fn binary_codec_rejects_truncation_trailing_data_and_forged_allocations() {
        let packet = encode(&UiEvent::Focused).unwrap();
        let mut trailing = packet.clone();
        trailing.push(0);
        assert!(decode::<UiEvent>(&trailing).is_err());
        for length in 0..packet.len() {
            assert!(decode::<UiEvent>(&packet[..length]).is_err());
        }
        // A declared list length cannot request unbounded allocations even
        // when the framed input itself fits in the pipe's byte limit.
        let huge = postcard::to_allocvec(&u64::MAX).unwrap();
        assert!(decode::<Vec<u64>>(&huge).is_err());
        assert!(decode::<Vec<u8>>(&vec![0; LIMIT + 1]).is_err());
        assert!(encode(&"x".repeat(LIMIT + 1)).is_err());
    }
}
