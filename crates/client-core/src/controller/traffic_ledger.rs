use super::{Api, decode_json};
use crate::config::multi_subscription::{strip_any_secondary_prefix, strip_secondary_prefix};
use anyhow::Result;
use chrono::{Duration, NaiveDate};
use reqwest::Method;
use serde::{Deserialize, Serialize};

pub const REQUIRED_TRAFFIC_LEDGER_V2_CAPABILITY: &str = "traffic-ledger-v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficGroupBy {
    App,
    Group,
    Policy,
    Source,
    Host,
    Interface,
    Day,
}

impl TrafficGroupBy {
    pub const ALL_TABLE_DIMS: [Self; 5] = [
        Self::App,
        Self::Group,
        Self::Policy,
        Self::Source,
        Self::Host,
    ];

    pub const fn as_param(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Group => "group",
            Self::Policy => "policy",
            Self::Source => "source",
            Self::Host => "host",
            Self::Interface => "interface",
            Self::Day => "day",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "app" => Some(Self::App),
            "group" => Some(Self::Group),
            "policy" => Some(Self::Policy),
            "source" => Some(Self::Source),
            "host" => Some(Self::Host),
            "interface" => Some(Self::Interface),
            "day" => Some(Self::Day),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrafficScope {
    #[default]
    All,
    Proxy,
    Direct,
}

impl TrafficScope {
    pub const fn as_param(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Proxy => "proxy",
            Self::Direct => "direct",
        }
    }

    pub const fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Proxy,
            2 => Self::Direct,
            _ => Self::All,
        }
    }

    pub const fn to_index(self) -> i32 {
        match self {
            Self::All => 0,
            Self::Proxy => 1,
            Self::Direct => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TrafficDateRange {
    #[default]
    Today,
    Last7Days,
    Last30Days,
    All,
    Custom {
        from: String,
        to: String,
    },
}

impl TrafficDateRange {
    pub const fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Last7Days,
            2 => Self::Last30Days,
            3 => Self::All,
            _ => Self::Today,
        }
    }

    pub const fn to_index(&self) -> i32 {
        match self {
            Self::Today => 0,
            Self::Last7Days => 1,
            Self::Last30Days => 2,
            Self::All => 3,
            Self::Custom { .. } => -1,
        }
    }

    pub fn resolve_dates(&self, today: NaiveDate) -> (String, String) {
        let fmt = |d: NaiveDate| d.format("%Y-%m-%d").to_string();
        match self {
            Self::Today => (fmt(today), fmt(today)),
            Self::Last7Days => (fmt(today - Duration::days(6)), fmt(today)),
            Self::Last30Days => (fmt(today - Duration::days(29)), fmt(today)),
            Self::All => ("1970-01-01".to_owned(), fmt(today)),
            Self::Custom { from, to } => (from.clone(), to.clone()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLedgerQuery {
    #[serde(default)]
    pub group_by: Vec<TrafficGroupBy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default)]
    pub traffic_scope: TrafficScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl TrafficLedgerQuery {
    pub fn by_param(&self) -> String {
        if self.group_by.is_empty() {
            return TrafficGroupBy::Host.as_param().to_owned();
        }
        self.group_by
            .iter()
            .map(|dim| dim.as_param())
            .collect::<Vec<_>>()
            .join(",")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLedgerRow {
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub day: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub via_upload: u64,
    #[serde(default)]
    pub via_download: u64,
    #[serde(default)]
    pub via_requests: u64,
}

impl TrafficLedgerRow {
    pub fn total(&self) -> u64 {
        self.upload.saturating_add(self.download)
    }

    pub fn effective_dim(&self, dim: TrafficGroupBy, primary: Option<TrafficGroupBy>) -> &str {
        let candidate = match dim {
            TrafficGroupBy::App => &self.app,
            TrafficGroupBy::Group => &self.group,
            TrafficGroupBy::Policy => &self.policy,
            TrafficGroupBy::Source => &self.source,
            TrafficGroupBy::Host => &self.host,
            TrafficGroupBy::Interface => &self.interface,
            TrafficGroupBy::Day => &self.day,
        };
        if !candidate.is_empty() {
            return candidate.as_str();
        }
        if primary == Some(dim) {
            return self.name.as_str();
        }
        ""
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLedgerOthers {
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub requests: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficLedgerReport {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub by: Option<TrafficGroupBy>,
    #[serde(default)]
    pub group_by: Vec<TrafficGroupBy>,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub proxy_upload: u64,
    #[serde(default)]
    pub proxy_download: u64,
    #[serde(default)]
    pub direct_upload: u64,
    #[serde(default)]
    pub direct_download: u64,
    #[serde(default)]
    pub db_size_bytes: u64,
    #[serde(default)]
    pub others: Option<TrafficLedgerOthers>,
    #[serde(default)]
    pub rows: Vec<TrafficLedgerRow>,
}

/// Strip internal `peko-sub-<hash>-` namespace prefix for user-facing display.
pub fn display_policy_name<'a>(policy: &'a str, source: &str) -> &'a str {
    strip_secondary_prefix(policy, source)
}

/// Strip internal `peko-sub-<hash>(-<digits>)?-` prefixes from every hop of a group chain.
pub fn display_group_name(raw: &str) -> String {
    if !raw.contains("peko-sub-") {
        return raw.to_owned();
    }
    raw.split(" → ")
        .map(strip_any_secondary_prefix)
        .collect::<Vec<_>>()
        .join(" → ")
}

impl Api {
    pub async fn traffic_ledger(&self, query: &TrafficLedgerQuery) -> Result<TrafficLedgerReport> {
        let mut url = self.url(&["traffic", "ledger"])?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("by", &query.by_param());
            if let Some(from) = &query.from {
                pairs.append_pair("from", from);
            }
            if let Some(to) = &query.to {
                pairs.append_pair("to", to);
            }
            if let Some(app) = &query.app {
                pairs.append_pair("app", app);
            }
            if let Some(group) = &query.group {
                pairs.append_pair("group", group);
            }
            if let Some(policy) = &query.policy {
                pairs.append_pair("policy", policy);
            }
            if let Some(source) = &query.source {
                pairs.append_pair("source", source);
            }
            if let Some(host) = &query.host {
                pairs.append_pair("host", host);
            }
            if let Some(interface) = &query.interface {
                pairs.append_pair("interface", interface);
            }
            if query.traffic_scope != TrafficScope::All {
                pairs.append_pair("traffic_scope", query.traffic_scope.as_param());
            }
            if let Some(limit) = query.limit {
                pairs.append_pair("limit", &limit.to_string());
            }
        }
        let response = self.read_response(url).await?;
        let response = Self::checked(response).await?;
        decode_json(response).await
    }

    pub async fn clear_traffic_ledger(&self) -> Result<()> {
        let url = self.url(&["traffic", "ledger"])?;
        let response = self.request(Method::DELETE, url).send().await?;
        Self::checked(response).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_ranges_resolve_expected_bounds() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 13).unwrap();
        assert_eq!(
            TrafficDateRange::Today.resolve_dates(today),
            ("2026-12-13".to_owned(), "2026-12-13".to_owned())
        );
        assert_eq!(
            TrafficDateRange::Last7Days.resolve_dates(today),
            ("2026-12-07".to_owned(), "2026-12-13".to_owned())
        );
        assert_eq!(
            TrafficDateRange::Last30Days.resolve_dates(today),
            ("2026-11-14".to_owned(), "2026-12-13".to_owned())
        );
        assert_eq!(
            TrafficDateRange::All.resolve_dates(today),
            ("1970-01-01".to_owned(), "2026-12-13".to_owned())
        );
    }

    #[test]
    fn query_joins_multi_dimension_by_param() {
        let query = TrafficLedgerQuery {
            group_by: vec![
                TrafficGroupBy::App,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy,
            ],
            ..TrafficLedgerQuery::default()
        };
        assert_eq!(query.by_param(), "app,group,policy");
    }

    #[test]
    fn report_deserializes_both_v1_and_v2_payloads() {
        let v1 = r#"{
            "enabled": true,
            "from": "2026-12-13",
            "to": "2026-12-13",
            "by": "host",
            "upload": 10,
            "download": 200,
            "requests": 3,
            "rows": [{"name": "example.com", "upload": 10, "download": 200, "requests": 3}]
        }"#;
        let parsed_v1: TrafficLedgerReport = serde_json::from_str(v1).unwrap();
        assert!(parsed_v1.enabled);
        assert_eq!(
            parsed_v1.rows[0].effective_dim(TrafficGroupBy::Host, parsed_v1.by),
            "example.com"
        );
        assert_eq!(parsed_v1.db_size_bytes, 0);

        let v2 = r#"{
            "enabled": true,
            "from": "2026-12-13",
            "to": "2026-12-13",
            "by": "app",
            "group_by": ["app", "group", "policy"],
            "upload": 10,
            "download": 200,
            "requests": 3,
            "proxy_upload": 10,
            "proxy_download": 200,
            "direct_upload": 0,
            "direct_download": 0,
            "db_size_bytes": 65536,
            "others": {"count": 2, "upload": 1, "download": 5, "requests": 1},
            "rows": [{
                "app": "WeChat.exe",
                "group": "Proxy → Auto",
                "policy": "HK-01",
                "source": "sub-a",
                "name": "WeChat.exe",
                "upload": 9,
                "download": 195,
                "requests": 2
            }]
        }"#;
        let parsed_v2: TrafficLedgerReport = serde_json::from_str(v2).unwrap();
        assert_eq!(
            parsed_v2.group_by,
            vec![
                TrafficGroupBy::App,
                TrafficGroupBy::Group,
                TrafficGroupBy::Policy
            ]
        );
        assert_eq!(parsed_v2.rows[0].group, "Proxy → Auto");
        assert_eq!(parsed_v2.db_size_bytes, 65536);
        assert_eq!(parsed_v2.others.unwrap().count, 2);
    }

    #[test]
    fn display_group_name_strips_secondary_prefixes_from_chain() {
        assert_eq!(
            display_group_name("peko-sub-deadbeef-Proxy → peko-sub-deadbeef-1-Auto"),
            "Proxy → Auto"
        );
        assert_eq!(display_group_name("Proxy → Auto"), "Proxy → Auto");
    }
}
